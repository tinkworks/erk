//! The entropy detector: a token that looks random, with no known format and no telling key, is
//! flagged as `high-entropy`. It catches what the format and context detectors miss, at the price of
//! false positives, so it has its own thresholds ([`Thresholds`]) and its own exclusions.
//!
//! The input is cut into words at blanks, quotes, brackets, `,`, `;`, `|`, any byte that is not
//! printable ASCII, and escapes: `\` with the character after it (`\n`, `\"`, `\\`), and the hex
//! digits of `\xXX`, `\uXXXX` and `\UXXXXXXXX`, so a token in a JSON or C string starts after the
//! escape and redacting it keeps the string valid. A placeholder of one of the scan's kinds (`[ERK:<kind>:<digest>]`)
//! is part of the word it is in (one of any other kind, `[ERK:hunter2]`, is text like any other), so redacted text is cut into the same words and redacting it twice changes nothing. The
//! body of a PEM block of public material (a certificate, a public key, a CRL, a signature) is
//! skipped through its matching `-----END` line, and so is a private key block that the
//! `private-key-block` detector finds; a block of any other label, or one with no matching `-----END`
//! line, is read like the rest.
//!
//! A URL in a word (`scheme://…`) is read by parts: its host and path are skipped, as they are full
//! of IDs, but for the token of a Telegram bot (`/bot<digits>:<token>`); each value of its query
//! and fragment is read on its own, percent escapes decoded. The rest of the word is read two ways:
//!
//! - **in pieces**: each run of base64 bytes (`A-Za-z0-9+/_-`, with up to two `=` of padding) is a
//!   token over [`Charset::Hex`] when it is all hex digits of one case, else over
//!   [`Charset::Base64`];
//! - **as a whole**, over the [`Charset::Symbols`] charset (every byte a word can hold), when no piece
//!   was a hit, for passwords such as `x7$Kq!2@pL#9vZm4` and `qIoK.Ri?vlL5=Xs`; the word must hold
//!   a symbol outside base64 (`!#$%&*.:?@^~`, or `=` that is not padding). After a name and `=` or
//!   `:` (`level=…`), only the value is read.
//!
//! A run of printable bytes that quotes, brackets, `,`, `;` or `|` cut into words, none of them a hit,
//! is read whole as a password too (`x7(Kq!2@pL,9vZm4`), when it has two of `!#$%&*?@^~` and none of
//! [`CODE_MARKS`].
//!
//! A token is a hit when it is at least as long as its charset's minimum, has every kind of
//! character its charset needs (a digit and a letter for hex; a digit, a lower and an upper case
//! letter for the others), and its Shannon entropy is at least its charset's share of the most a
//! token of its length can have over that charset. Then [`is_excluded`] drops shapes that are random
//! but no secret: hex of a digest's length, digests after a hash label (`sha256:`, `sha512-`,
//! `h1:`), UUIDs, base64 images and data URIs, SSH public keys, alphabets and other runs of
//! consecutive characters, names (words joined by punctuation, words in camel case), GitHub node IDs,
//! Android app directories, Swift mangled symbols and a provider key prefix on its own. Base64 of PEM
//! text with a private key header anywhere in its first 64 KiB (`LS0tLS1CRUdJTi…` as in a
//! kubeconfig, or a bundle that starts with a certificate or `Bag Attributes`) is a hit whatever its
//! length. Base64 of any other PEM text (`LS0tLS1CRUdJTi…`, an `API KEY` block) that decodes to text
//! whole, within those 64 KiB, is read decoded as plain text is: it is a hit, redacted whole, when
//! that text has one, so a certificate or public key in it is skipped and a block of any other label
//! is read line by line. Text that comes of decoding is not decoded again.
//!
//! Base64 that a writer wrapped into lines is a token a line, and its last line is often too short to be
//! one. So when a base64 hit fills a line of [`WRAP_MIN`] characters or more, the shorter line after it is
//! a hit too, one of its own, if it looks like the rest ([`wrapped_tail`], [`ends_base64`]).
//!
//! Issue #28 lowers false positives further with tot's classifier: [`judge`] passes each token the
//! rules here call secret to an optional [`Classifier`](crate::Classifier) with bounded context
//! (see `src/classifier.rs` and `docs/tot-classifier.md`). With no classifier attached the detector
//! behaves exactly as without the seam.
//!
//! Scanning is linear: every byte is in at most one word and one run, or in a skipped block; a word
//! shorter than the smallest minimum is skipped, a longer one is searched once for URLs, read once in
//! pieces and at most once as a whole; a run is read at most once; and each test of a token is one
//! pass over it or over a bounded prefix. The look past a hit for the last line of wrapped base64 reads
//! fewer bytes than the hit has, and at most [`WRAP_PREFIX`] before it.
//! Tokens longer than [`MAX_TOKEN`] are skipped before any test, but for base64 of PEM text, of
//! which at most [`BASE64_PEM_SCAN`] characters are decoded, and fewer when they decode to no text.
//! The decoded text is scanned once, by a detector that decodes nothing, so it costs one more pass
//! over at most as many bytes as the run.

use std::ops::Range;
use std::sync::Arc;

use crate::anchors::PrefixId;
use crate::classifier::{CONTEXT_BYTES, Classifier, Context, DecisionPolicy, Verdict, classify_decision};
use crate::detect::{Detector, Hits};
use crate::formats::{blob, key_lines};
use crate::known::Harmless;
use crate::report::{Kind, KindName};

pub(crate) struct HighEntropy;

impl KindName for HighEntropy {
    const NAME: &'static str = "high-entropy";
}

/// The longest token the detector reads. Longer runs are blobs (images, encoded files, minified
/// data), not credentials, and are skipped; base64 of a PEM private key is the one exception.
pub(crate) const MAX_TOKEN: usize = 512;

/// The shortest line that counts as wrapped. Writers of base64 wrap at 64 characters (PEM, `openssl`), 70
/// (Python's `textwrap`) or 76 (MIME, GNU `base64`).
const WRAP_MIN: usize = 64;

/// How far back from a token its line may start for [`wrapped_tail`] to read what stands before it.
const WRAP_PREFIX: usize = 128;

/// The shortest last line of wrapped base64 that is taken with no `=` to say that it is one: fewer random
/// characters look too much like a name (`iOS17`, `v2Rc1`).
const BARE_TAIL_MIN: usize = 8;

/// The characters a token is made of, which bound how much entropy it can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Charset {
    /// `0-9a-f` or `0-9A-F`.
    Hex,
    /// `A-Za-z0-9+/_-`: standard and url-safe base64, and alphanumeric tokens.
    Base64,
    /// Every byte a word can hold: `A-Za-z0-9` and `!#$%&*+-./:=?@^_~`.
    Symbols,
}

impl Charset {
    /// How many distinct characters the charset has.
    const fn size(self) -> usize {
        match self {
            Self::Hex => 16,
            Self::Base64 => 64,
            Self::Symbols => 79,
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
    /// The number of [`PEM_BEGIN`].
    pem: PrefixId,
    /// Whether base64 of PEM text is decoded and read as text: false when reading text that was
    /// decoded, so decoding happens once and the scan stays linear.
    decodes: bool,
    /// Optional tot classifier consulted by [`Self::judge`] for every candidate; none by default.
    classifier: Option<Arc<dyn Classifier>>,
    policy: DecisionPolicy,
    /// The strings a person marked as harmless, which [`Self::judge`] drops; none by default.
    harmless: Option<Arc<Harmless>>,
}

impl Entropy {
    pub(crate) fn new(thresholds: Thresholds) -> Self {
        Self { thresholds, pem: PrefixId::of(PEM_BEGIN), decodes: true, classifier: None, policy: DecisionPolicy::DEFAULT, harmless: None }
    }

    /// Attaches a classifier and its policy; `Self::default()` and the other constructors build no
    /// classifier, so their output is unchanged.
    pub(crate) fn with_classifier(mut self, classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Self {
        self.classifier = Some(Arc::from(classifier));
        self.policy = policy;
        self
    }

    /// Drops the tokens in `harmless`, before any classifier is asked.
    pub(crate) fn with_harmless(mut self, harmless: Harmless) -> Self {
        self.harmless = Some(Arc::new(harmless));
        self
    }

    /// True if `text`, base64 of PEM text decoded, holds a hit when read as plain text is.
    fn finds_in_decoded(&self, text: &[u8]) -> bool {
        // Room for one hit: a second push overflows, and the detector stops.
        let mut found = Hits::after(1, 0, Vec::new());
        let decoded = Self {
            thresholds: self.thresholds,
            pem: self.pem,
            decodes: false,
            classifier: self.classifier.clone(),
            policy: self.policy,
            harmless: self.harmless.clone(),
        };
        decoded.detect(text, &mut found);
        found.len() > 0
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
    /// The range of the word the token is in.
    pub(crate) word: Range<usize>,
    pub(crate) charset: Charset,
}

impl Entropy {
    /// True if a person marked the candidate's bytes, padding included, as harmless.
    fn marked(&self, candidate: &Candidate<'_>) -> bool {
        let bytes = candidate.input.get(candidate.range.clone()).unwrap_or_default();
        self.harmless.as_deref().is_some_and(|harmless| harmless.contains(bytes))
    }

    /// The last word on a [`Candidate`]: true to keep (report) the detector's hit.
    ///
    /// A candidate that a person marked as harmless ([`Self::marked`]) is dropped first.
    /// With no classifier attached every other candidate is kept, with no call and no allocation. With
    /// one, the candidate's hit range is passed with at most [`CONTEXT_BYTES`] bytes on each side
    /// to the classifier; only a valid, low-score, confident decision suppresses the hit. Errors,
    /// invalid decisions, invalid policies, low confidence and classifier panics all keep it.
    fn judge(&self, candidate: &Candidate<'_>) -> bool {
        if self.marked(candidate) {
            return false;
        }
        let Some(classifier) = self.classifier.as_deref() else {
            return true;
        };
        let bytes = candidate.input.get(candidate.range.clone()).unwrap_or_default();
        let context = Context::around(candidate.input, candidate.range.clone(), HighEntropy::NAME, CONTEXT_BYTES);
        let Ok(outcome) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| classifier.classify(bytes, &context))) else {
            return true;
        };
        matches!(classify_decision(outcome, &self.policy), Verdict::Keep)
    }
}

/// The entropy detector.
pub(crate) fn detectors() -> Vec<Box<dyn Detector>> {
    vec![Box::new(Entropy::default())]
}

/// The entropy detector with `classifier` and `policy` attached.
pub(crate) fn detectors_with_classifier(classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Vec<Box<dyn Detector>> {
    vec![Box::new(Entropy::default().with_classifier(classifier, policy))]
}

/// The entropy detector without the strings in `harmless`, and with a classifier for the others if
/// one is given.
pub(crate) fn detectors_with_harmless(
    harmless: Harmless,
    classifier: Option<(Box<dyn Classifier>, DecisionPolicy)>,
) -> Vec<Box<dyn Detector>> {
    let entropy = Entropy::default().with_harmless(harmless);
    vec![Box::new(match classifier {
        Some((classifier, policy)) => entropy.with_classifier(classifier, policy),
        None => entropy,
    })]
}

impl Detector for Entropy {
    fn kind(&self) -> Kind {
        Kind::of::<HighEntropy>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        // No token is shorter than the smallest minimum, so a shorter word is skipped unread.
        let shortest = self.shortest_text();
        let mut word: Option<usize> = None;
        // The run of printable bytes the word is in, and how many hits there were when it started.
        let mut chunk: Option<(usize, usize)> = None;
        let mut at = 0;
        // The lines of the last public block that has something around them.
        let mut public: Vec<Range<usize>> = Vec::new();
        // Where the next PEM header is, which a skip must not pass.
        let mut pem = hits.next_prefix(input, self.pem, 0).unwrap_or(input.len());
        // Stops only once a hit was refused: the scan then fails, so no secret is left unredacted.
        while let Some(&b) = input.get(at) {
            if word.is_none() && chunk.is_none() && shortest >= SKIP {
                if at > pem {
                    pem = hits.next_prefix(input, self.pem, at).unwrap_or(input.len());
                }
                let next = skip_short_runs(input, at, pem);
                if next > at {
                    at = next;
                    continue;
                }
            }
            if let Some(end) = hits.public_until(at).or_else(|| crate::detect::end_of_range_at(&public, at)) {
                // What stands right before it is read.
                if let Some(start) = word.take()
                    && at.saturating_sub(start) >= shortest
                {
                    self.word(input, start..at, hits);
                }
                if let Some((start, before)) = chunk.take()
                    && hits.len() == before
                {
                    self.chunk(input, start..at, hits);
                }
                if hits.overflowed() {
                    return;
                }
                at = end;
                continue;
            }
            // The marker of a diff's line may stand right before a header.
            let marked = || {
                word.is_some_and(|start| start.saturating_add(1) == at)
                    && matches!(at.checked_sub(1).and_then(|i| input.get(i)), Some(b'+' | b'-'))
            };
            if b == b'-'
                && (word.is_none() || marked())
                && let Some(block) = pem_block_end(input, at)
            {
                match block {
                    PemEnd::Whole(end) => {
                        at = end.max(at.saturating_add(1));
                        word = None;
                        chunk = None;
                    }
                    PemEnd::Lines(parts) => public = parts,
                }
                continue;
            }
            // A placeholder is part of the word it is in, as the secret it replaced was: so the
            // redacted text is cut into the same words, and redacting it again finds nothing new.
            if b == b'['
                && let Some(len) = hits.placeholder_at(at)
            {
                word.get_or_insert(at);
                chunk.get_or_insert((at, hits.len()));
                at = at.saturating_add(len);
                continue;
            }
            if is_word_byte(b) {
                word.get_or_insert(at);
            } else if let Some(start) = word.take()
                && at.saturating_sub(start) >= shortest
            {
                // One that ends in this word is read with it: what follows it there may be a secret.
                if let Some(end) = wrapped_block_end(input, start).filter(|&end| end > at) {
                    // What stands before it is read, up to the word.
                    if let Some((chunk_start, before)) = chunk.take()
                        && hits.len() == before
                    {
                        self.chunk(input, chunk_start..start, hits);
                    }
                    at = end;
                    continue;
                }
                self.word(input, start..at, hits);
                if hits.overflowed() {
                    return;
                }
            }
            if b.is_ascii_graphic() {
                chunk.get_or_insert((at, hits.len()));
            } else if let Some((start, before)) = chunk.take()
                && hits.len() == before
            {
                self.chunk(input, start..at, hits);
            }
            at = if b == b'\\' { escape_end(input, at) } else { at.saturating_add(1) };
        }
        if let Some(start) = word
            && input.len().saturating_sub(start) >= shortest
        {
            self.word(input, start..input.len(), hits);
        }
        if let Some((start, before)) = chunk
            && hits.len() == before
        {
            self.chunk(input, start..input.len(), hits);
        }
    }

    fn shortest_text(&self) -> usize {
        self.thresholds.hex.min_len.min(self.thresholds.base64.min_len).min(self.thresholds.symbols.min_len)
    }
}

/// How many bytes [`skip_short_runs`] looks at together.
const SKIP: usize = 16;

/// Past the runs of printable bytes from `at` on that are shorter than [`SKIP`]: no word in one is long
/// enough to be read, nor is the run itself. `at` is not inside a run. It stops at a run that may be
/// longer, at a `\`, as an escape can carry a run on over a blank, and before a `-----BEGIN ` (`pem` is
/// where the next is), as the text up to that block's end is not read.
///
/// Among any [`SKIP`] bytes with one that is not printable, no run that ends before it is longer than
/// that. So it goes on after the last such byte of each [`SKIP`] bytes.
fn skip_short_runs(input: &[u8], mut at: usize, pem: usize) -> usize {
    let from = at;
    while let Some(&window) = input.get(at..).and_then(<[u8]>::first_chunk::<SKIP>) {
        // Read whole, with no early end, so it compiles to vector code.
        let escaped = window.iter().fold(0, |any, &b| any | u8::from(b == b'\\')) != 0;
        if escaped {
            break;
        }
        let Some(last) = window.iter().rposition(|b| !b.is_ascii_graphic()) else { break };
        let next = at.saturating_add(last).saturating_add(1);
        if next > pem {
            break;
        }
        at = next;
    }
    crate::work::add(at.saturating_sub(from));
    at
}

/// The end of the escape that starts with the `\` at `at`: the character after it, and the hex
/// digits of `\xXX`, `\uXXXX` and `\UXXXXXXXX`.
fn escape_end(input: &[u8], at: usize) -> usize {
    let letter = at.saturating_add(1);
    let digits = match input.get(letter) {
        None => return letter,
        Some(b'x') => 2,
        Some(b'u') => 4,
        Some(b'U') => 8,
        Some(_) => 0,
    };
    let after = letter.saturating_add(1);
    let hex = input.get(after..).unwrap_or_default().iter().take(digits).take_while(|b| b.is_ascii_hexdigit()).count();
    after.saturating_add(hex)
}

impl Entropy {
    /// Reads a run of printable bytes with no hit in its words as a password over all printable
    /// ASCII, when quotes, brackets or `,;|` cut it into words: `x7(Kq!2@pL,9vZm4`.
    fn chunk(&self, input: &[u8], chunk: Range<usize>, hits: &mut Hits) {
        let bytes = input.get(chunk.clone()).unwrap_or_default();
        // A placeholder the scan could have written in the run would make redacting twice redact
        // more; one of another kind (`[ERK:hunter2]`) is text like any other (#112).
        if hits.placeholder_in(chunk.clone()) {
            return;
        }
        let lead = bytes.iter().take_while(|&&b| !is_word_byte(b)).count();
        let trail = bytes.get(lead..).unwrap_or_default().iter().rev().take_while(|&&b| !is_word_byte(b)).count();
        let range = chunk.start.saturating_add(lead)..chunk.end.saturating_sub(trail);
        let bytes = input.get(range.clone()).unwrap_or_default();
        if bytes.iter().all(|&b| is_word_byte(b)) || bytes.contains(&b'\\') {
            return;
        }
        let threshold = self.thresholds.symbols;
        if bytes.len() < threshold.min_len || bytes.len() > MAX_TOKEN || !mixed(bytes, Charset::Symbols) {
            return;
        }
        let most = (bytes.len().min(94) as f64).log2();
        if shannon(bytes) < threshold.min_share * most
            || structured(bytes)
            || numeric(bytes)
            || bytes.iter().filter(|b| RARE.contains(b)).count() < 2
            || CODE_MARKS.iter().any(|mark| contains(bytes, mark))
        {
            return;
        }
        let candidate = Candidate { input, range: range.clone(), word: range, charset: Charset::Symbols };
        if !is_excluded(&candidate) && self.judge(&candidate) {
            hits.push(candidate.range);
        }
    }

    /// Reads one word: its URLs by parts, the rest in pieces and as a whole.
    fn word(&self, input: &[u8], word: Range<usize>, hits: &mut Hits) {
        let mut at = word.start;
        let mut next = next_url(input, word.start, word.end);
        while let Some(url) = next {
            if hits.overflowed() {
                return;
            }
            self.plain(input, at..url.scheme, &word, hits);
            let following = next_url(input, url.rest, word.end);
            let end = following.as_ref().map_or(word.end, |f| f.scheme);
            self.url(input, url.rest..end, &word, hits);
            at = end;
            next = following;
        }
        self.plain(input, at..word.end, &word, hits);
    }

    /// Reads what follows a URL's `://`, up to `rest.end`: the host and path are skipped but for a
    /// Telegram bot token; each query and fragment value is read on its own.
    fn url(&self, input: &[u8], rest: Range<usize>, word: &Range<usize>, hits: &mut Hits) {
        let bytes = input.get(rest.clone()).unwrap_or_default();
        let path_len = bytes.iter().position(|&b| b == b'?' || b == b'#').unwrap_or(bytes.len());
        self.telegram(input, rest.start..rest.start.saturating_add(path_len), hits);
        let mut at = rest.start.saturating_add(path_len);
        while at < rest.end && !hits.overflowed() {
            // `at` is on a `?`, `#` or `&`; the parameter runs to the next one.
            let from = at.saturating_add(1);
            let tail = input.get(from..rest.end).unwrap_or_default();
            let len = tail.iter().position(|&b| matches!(b, b'?' | b'#' | b'&')).unwrap_or(tail.len());
            let param = from..from.saturating_add(len);
            let eq = input.get(param.clone()).unwrap_or_default().iter().position(|&b| b == b'=');
            let value = eq.map_or(param.clone(), |eq| param.start.saturating_add(eq).saturating_add(1)..param.end);
            self.value(input, value, word, hits);
            at = param.end;
        }
    }

    /// A Telegram bot token in a URL path, `/bot<digits>:<token>`: the digits and the token.
    fn telegram(&self, input: &[u8], path: Range<usize>, hits: &mut Hits) {
        let mut at = path.start;
        while let Some(rest) = input.get(at..path.end) {
            let Some(found) = find(rest, b"/bot") else { return };
            let digits = at.saturating_add(found).saturating_add(4);
            at = digits;
            let id = input.get(digits..path.end).unwrap_or_default().iter().take_while(|b| b.is_ascii_digit()).count();
            let colon = digits.saturating_add(id);
            if !(5..=16).contains(&id) || input.get(colon) != Some(&b':') {
                continue;
            }
            let token = colon.saturating_add(1);
            let len = input.get(token..path.end).unwrap_or_default().iter().take_while(|&&b| is_base64(b) && b != b'/').count();
            let body = input.get(token..token.saturating_add(len)).unwrap_or_default();
            if (30..=64).contains(&len) && self.random(body, Charset::Base64) {
                hits.push(digits..token.saturating_add(len));
            }
            at = token.saturating_add(len);
        }
    }

    /// Reads a query or fragment value: whole when its percent escapes decode to one token, else like
    /// any other part of a word.
    fn value(&self, input: &[u8], value: Range<usize>, word: &Range<usize>, hits: &mut Hits) {
        let bytes = input.get(value.clone()).unwrap_or_default();
        if bytes.contains(&b'%')
            && let Some(decoded) = percent_decoded(bytes)
        {
            let body: &[u8] = decoded.strip_suffix(b"==").or_else(|| decoded.strip_suffix(b"=")).unwrap_or(&decoded);
            if !body.is_empty() && body.iter().all(|&b| is_base64(b)) {
                let charset = if is_hex(body) { Charset::Hex } else { Charset::Base64 };
                if self.random(body, charset) && !excluded_body(body, charset) {
                    let candidate = Candidate { input, range: value, word: word.clone(), charset };
                    if self.judge(&candidate) {
                        hits.push(candidate.range);
                    }
                }
                return;
            }
        }
        self.plain(input, value, word, hits);
    }

    /// Reads a part of a word with no URL in it: in pieces, then each stretch between the pieces that
    /// were hits as a whole, unless a piece in it was claimed. A placeholder ends a stretch as the hit
    /// it replaced did, and the exclusions see only the word after it, so redacting twice changes
    /// nothing.
    fn plain(&self, input: &[u8], part: Range<usize>, word: &Range<usize>, hits: &mut Hits) {
        let mut word = word.clone();
        let word = &mut word;
        let mut stretch = part.start;
        let mut claimed = false;
        let mut at = part.start;
        while at < part.end && !hits.overflowed() {
            if let Some(len) = hits.placeholder_at(at).filter(|&len| at.saturating_add(len) <= part.end) {
                if !claimed {
                    self.symbols(input, stretch..at, word, hits);
                }
                at = at.saturating_add(len);
                (stretch, claimed, word.start) = (at, false, at);
                continue;
            }
            let run = input.get(at..part.end).unwrap_or_default().iter().take_while(|&&b| is_base64(b)).count();
            if run == 0 {
                at = at.saturating_add(1);
                continue;
            }
            let body_end = at.saturating_add(run);
            let pad = input.get(body_end..part.end).unwrap_or_default().iter().take(2).take_while(|&&b| b == b'=').count();
            let padded = body_end.saturating_add(pad);
            // `=` followed by more of the word is an assignment, not padding.
            let more = padded < part.end && input.get(padded).is_some_and(|&b| is_base64(b) || b == b'=');
            let end = if more { body_end } else { padded };
            match self.token(input, at..body_end, end, word, hits) {
                Piece::Hit | Piece::Dropped => {
                    if !claimed {
                        self.symbols(input, stretch..at, word, hits);
                    }
                    (stretch, claimed) = (end, false);
                }
                Piece::Claimed => claimed = true,
                Piece::Miss => {}
            }
            at = body_end.max(end);
        }
        if !claimed {
            self.symbols(input, stretch..part.end, word, hits);
        }
    }

    /// Reads a part of a word whole, as a password over [`Charset::Symbols`]: after a name and `=` or
    /// `:`, the value only.
    fn symbols(&self, input: &[u8], part: Range<usize>, word: &Range<usize>, hits: &mut Hits) {
        let bytes = input.get(part.clone()).unwrap_or_default();
        let range = assignment_value(bytes).map_or(part.clone(), |at| part.start.saturating_add(at)..part.end);
        let bytes = input.get(range.clone()).unwrap_or_default();
        let trimmed = bytes.strip_suffix(b"==").or_else(|| bytes.strip_suffix(b"=")).unwrap_or(bytes);
        if !trimmed.iter().any(|&b| SYMBOLS.contains(&b) || b == b'=')
            || !self.random(bytes, Charset::Symbols)
            || (structured(bytes) && bytes.iter().filter(|b| RARE.contains(b)).count() < 2)
            || numeric(bytes)
            || is_mktemp(bytes)
            || percent_encoded(bytes)
        {
            return;
        }
        let candidate = Candidate { input, range, word: word.clone(), charset: Charset::Symbols };
        if !is_excluded(&candidate) && self.judge(&candidate) {
            hits.push(candidate.range);
        }
    }

    /// Reads one base64 run, `body`, whose padding (if any) ends at `end`.
    fn token(&self, input: &[u8], body: Range<usize>, end: usize, word: &Range<usize>, hits: &mut Hits) -> Piece {
        let bytes = input.get(body.clone()).unwrap_or_default();
        if let Some(pem) = base64_pem(bytes) {
            let hit = match pem {
                Base64Pem::Private => true,
                Base64Pem::Text(text) => self.decodes && self.finds_in_decoded(&text),
                Base64Pem::Cut => false,
            };
            if hit {
                hits.push(body.start..end);
                self.tail(input, &body, end, hits);
                return Piece::Hit;
            }
            return Piece::Claimed;
        }
        if is_ssh_public_key(bytes) {
            return Piece::Claimed;
        }
        let charset = if is_hex(bytes) { Charset::Hex } else { Charset::Base64 };
        if !self.random(bytes, charset) {
            return Piece::Miss;
        }
        let candidate = Candidate { input, range: body.start..end, word: word.clone(), charset };
        // A mark comes first, so that it holds for a candidate the exclusions would claim.
        if self.marked(&candidate) {
            return Piece::Dropped;
        }
        if is_excluded(&candidate) {
            return Piece::Claimed;
        }
        if !self.judge(&candidate) {
            return Piece::Dropped;
        }
        hits.push(candidate.range);
        if charset == Charset::Base64 {
            self.tail(input, &body, end, hits);
        }
        Piece::Hit
    }

    /// Pushes the last line of wrapped base64 whose line before it is the hit `body`, which ends at `end`
    /// with its padding. It is a hit of its own, so the line break stays and a mark on `body` is for the
    /// same bytes as ever. The classifier isn't asked: what it said of `body` holds for the rest of it.
    fn tail(&self, input: &[u8], body: &Range<usize>, end: usize, hits: &mut Hits) {
        // Padding ends the base64.
        if end != body.end || !(WRAP_MIN..=MAX_TOKEN).contains(&body.len()) {
            return;
        }
        let Some((tail, tail_end)) = wrapped_tail(input, body) else { return };
        let bytes = input.get(tail.clone()).unwrap_or_default();
        // One that is a token is read as one, with the exclusions and the classifier.
        if self.random(bytes, Charset::Base64)
            || !ends_base64(bytes, tail_end.saturating_sub(tail.end), input.get(body.clone()).unwrap_or_default())
            // The first line of a public block the scan was told of. `Parts::blocks` leaves out each block with a hit
            // in one of its parts, so this holds only for a scan that is told of one anyway.
            || hits.public_until(tail.start).is_some()
        {
            return;
        }
        let range = tail.start..tail_end;
        if !self.marked(&Candidate { input, range: range.clone(), word: range.clone(), charset: Charset::Base64 }) {
            hits.push(range);
        }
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

/// What reading one base64 run found.
enum Piece {
    /// A secret, pushed.
    Hit,
    /// A hit that a mark or the classifier dropped. It ends the stretch as a hit does, so what
    /// stands beside it is read as it was before.
    Dropped,
    /// Random but no secret (an exclusion), or base64 of PEM text with no secret in it (a
    /// certificate, a public key): the stretch it is in is not read as a password, which would find
    /// the same shape again.
    Claimed,
    /// Not random.
    Miss,
}

/// The line after the one that ends with the token `full`, and where its padding ends, if that line is
/// shorter than `full` and holds only base64 after what `full` has before it on its line (an indent, the
/// marker of a diff, a comment mark), or after the same indent when that is other text.
///
/// A line ends at a real line break, at one escaped in a string, at the end of the input or, for the last
/// one, at the quote that closes the string.
fn wrapped_tail(input: &[u8], full: &Range<usize>) -> Option<(Range<usize>, usize)> {
    let mut next = line_break_end(input, full.end)?;
    let escaped = input.get(full.end) == Some(&b'\\');
    if input.get(full.end..next) == Some(br"\r") && input.get(next..)?.starts_with(br"\n") {
        next = next.saturating_add(2);
    }
    let from = full.start.saturating_sub(WRAP_PREFIX);
    let before = input.get(from..full.start)?;
    // Where the line of `full` starts: in a string with escaped line breaks, maybe where the string does.
    let starts = |i: usize| match before.get(i) {
        Some(b'\n' | b'\r') => true,
        Some(b'n' | b'r') => escaped && i.checked_sub(1).and_then(|i| before.get(i)) == Some(&b'\\'),
        Some(b'"' | b'\'' | b'`') => escaped,
        _ => false,
    };
    let start = match (0..before.len()).rev().find(|&i| starts(i)) {
        Some(i) => i.saturating_add(1),
        None if from == 0 => 0,
        None => return None,
    };
    let prefix = before.get(start..)?;
    let rest = input.get(next..)?;
    let indent = prefix.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    let skipped = if rest.starts_with(prefix) { prefix.len() } else { indent };
    if !rest.starts_with(prefix.get(..skipped)?) {
        return None;
    }
    let line = rest.get(skipped..)?;
    let len = line.iter().take(full.len()).take_while(|&&b| is_base64(b)).count();
    let pad = line.get(len..)?.iter().take(2).take_while(|&&b| b == b'=').count();
    let total = len.saturating_add(pad);
    if len == 0 || total >= full.len() {
        return None;
    }
    let at = next.saturating_add(skipped);
    let end = at.saturating_add(total);
    let ends = input.get(end).is_none_or(|b| matches!(b, b'"' | b'\'' | b'`')) || line_break_end(input, end).is_some();
    ends.then(|| (at..at.saturating_add(len), end))
}

/// The marker of a diff that the line `full` of wrapped base64 starts with, as `+` and `-` are base64 too.
/// Writers wrap at an even width, so a line of 64, 70 or 76 that starts with one is all data, and one of 65,
/// 71 or 77 has a marker.
fn diff_marker(full: &[u8]) -> Option<u8> {
    full.first().copied().filter(|b| matches!(b, b'+' | b'-') && !full.len().is_multiple_of(2))
}

/// True if `body` with `pad` characters of padding looks like the last line of the base64 that the line
/// `full` is of, and not like a word that comes next. Most of the evidence is in how base64 ends: in a whole
/// group of four characters, with no bit set that holds no data. The marker of a diff counts on neither line,
/// and if `full` has one, `body` must have the same.
fn ends_base64(body: &[u8], pad: usize, full: &[u8]) -> bool {
    let marker = diff_marker(full);
    let body = match marker {
        Some(marker) => body.strip_prefix(&[marker]),
        None => Some(body),
    };
    let Some(body) = body else { return false };
    let width = full.len().saturating_sub(usize::from(marker.is_some()));
    // How many characters the lines before it leave open in a group: none for 64 and 76, 0 or 2 for 70.
    let unit = match width % 4 {
        0 => 4,
        2 => 2,
        _ => 1,
    };
    if !body.len().saturating_add(pad).is_multiple_of(unit) {
        return false;
    }
    let unused = match pad {
        0 => 0,
        1 => 0b11,
        _ => 0b1111,
    };
    if body.last().and_then(|&b| base64_value(b)).is_none_or(|last| last & unused != 0) {
        return false;
    }
    if pad == 2 {
        return body.len() >= 2;
    }
    if is_name_part(body) || excluded_body(body, Charset::Base64) {
        return false;
    }
    // `=` ends an assignment to nothing too, but of a name. With none, it has to be as mixed as a token is,
    // and its runs of one case or of digits no longer than 2.25 characters on average.
    pad == 1
        || (body.len() >= BARE_TAIL_MIN && mixed(body, Charset::Base64) && runs(body).saturating_mul(9) >= alnum(body).saturating_mul(4))
}

/// Bytes that end a word: blanks, quotes, brackets, `,`, `;`, `|`, `\`, and anything that is not
/// printable ASCII.
#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(b, b'"' | b'\'' | b'`' | b',' | b';' | b'|' | b'\\' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'<' | b'>')
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

/// The symbols outside base64 that make a word a [`Charset::Symbols`] candidate (so does `=` that
/// is not padding).
const SYMBOLS: &[u8] = b"!#$%&*.:?@^~";

/// The symbols that names, paths and versions seldom hold. A word with two of them is read as a
/// password even when its parts look like names.
const RARE: &[u8] = b"!#$%&*?@^~";

/// What marks a run of printable bytes as code rather than a password: character ranges of a
/// regular expression, a template or shell substitution, a percent escape, a call chain (`).`,
/// `?.`, `!.`), a Rust raw string.
const CODE_MARKS: &[&[u8]] = &[b"a-z", b"A-Z", b"0-9", b"${", b"$(", b"%2", b"%3", b"%C", b"%E", b").", b"?.", b"!.", b"r#\""];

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
    crate::work::add(bytes.len());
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

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let found = haystack.windows(needle.len()).position(|w| w == needle);
    crate::work::add(found.unwrap_or(haystack.len()));
    found
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

// --- URLs ------------------------------------------------------------------------------------------

/// The longest URL scheme read (`postgresql+psycopg2`, `chrome-extension`).
const MAX_SCHEME: usize = 24;

struct Url {
    /// Where the scheme starts.
    scheme: usize,
    /// Just after `://`.
    rest: usize,
}

/// The first URL in `input[from..end]`: a scheme of up to [`MAX_SCHEME`] bytes that starts with a
/// letter and is not itself random, then `://`. A random token before `://` is no scheme, so it is
/// still read.
fn next_url(input: &[u8], from: usize, end: usize) -> Option<Url> {
    let mut at = from;
    loop {
        let colon = at.saturating_add(find(input.get(at..end)?, b"://")?);
        at = colon.saturating_add(3);
        let before = input.get(from..colon)?;
        let len = before
            .iter()
            .rev()
            .take(MAX_SCHEME.saturating_add(1))
            .take_while(|&&b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
            .count();
        let scheme = before.get(before.len().saturating_sub(len)..)?;
        if (1..=MAX_SCHEME).contains(&len) && scheme.first().is_some_and(u8::is_ascii_alphabetic) && !mixed(scheme, Charset::Base64) {
            return Some(Url { scheme: colon.saturating_sub(len), rest: at });
        }
    }
}

/// Decodes `%XX` escapes. None if the result would be longer than a token can be, or an escape is
/// broken.
fn percent_decoded(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        if out.len() > MAX_TOKEN {
            return None;
        }
        if b == b'%' {
            let hex = bytes.get(at.saturating_add(1)..at.saturating_add(3))?;
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            at = at.saturating_add(3);
        } else {
            out.push(b);
            at = at.saturating_add(1);
        }
    }
    Some(out)
}

// --- PEM and SSH -------------------------------------------------------------------------------------

const PEM_BEGIN: &[u8] = crate::formats::BEGIN;
const PEM_END: &[u8] = b"-----END ";
const PEM_DASHES: &[u8] = b"-----";
/// The longest label between `BEGIN ` and `-----`.
const PEM_LABEL_LIMIT: usize = 40;
/// Base64 of `-----BEGIN`.
const BASE64_PEM: &[u8] = b"LS0tLS1CRUdJTi";
/// How many characters of base64 of PEM text are decoded to look for a private key header: 64 KiB,
/// some thirty certificates before the key.
const BASE64_PEM_SCAN: usize = 64 * 1024;
/// The longest base64 run the detector redacts as PEM text: a longer run is a blob, as for every
/// token over [`MAX_TOKEN`], and is skipped. It bounds the hit span of the base64 PEM exception.
const MAX_BASE64_PEM_SPAN: usize = BASE64_PEM_SCAN;
/// The longest public PEM block skipped as public material; a longer block (or one with no matching
/// `-----END` line within it) is read line by line, so the skip never needs unbounded lookahead.
pub(crate) const MAX_PEM_BLOCK: usize = BASE64_PEM_SCAN;

/// The label of a PEM header whose `-----BEGIN ` ends just before `rest`: upper case letters, digits,
/// dots (`X9.42`) and spaces, then `-----`.
fn pem_label(rest: &[u8]) -> Option<&[u8]> {
    let window = rest.get(..rest.len().min(PEM_LABEL_LIMIT.saturating_add(PEM_DASHES.len())))?;
    let label = window.get(..find(window, PEM_DASHES)?)?;
    (!label.is_empty() && label.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'.')).then_some(label)
}

/// Labels of PEM blocks that hold public material only: certificates, CRLs, certificate requests,
/// public keys and signatures. The body of such a block is skipped; a block of any other label is
/// read like the rest.
const PUBLIC_PEM_LABELS: &[&[u8]] = &[
    b"CERTIFICATE",
    b"CERTIFICATE REQUEST",
    b"CMS",
    b"DH PARAMETERS",
    b"DSA PARAMETERS",
    b"NEW CERTIFICATE REQUEST",
    b"PGP PUBLIC KEY BLOCK",
    b"PGP SIGNATURE",
    b"PKCS7",
    b"PUBLIC KEY",
    b"RSA PUBLIC KEY",
    b"SSH2 PUBLIC KEY",
    b"TRUSTED CERTIFICATE",
    b"X509 CRL",
    b"X9.42 DH PARAMETERS",
];

/// The longest armor header line (`Version: …`, `Comment: …`) read in a skipped block.
const PEM_HEADER_LIMIT: usize = 256;

/// Where to resume after a PEM block that starts at `at`, if the detector skips it: a block of
/// public material ([`PUBLIC_PEM_LABELS`]) through its matching `-----END` line, and a private key
/// block the `private-key-block` detector finds. The lines of either may have something around them, as
/// in a diff or a string of code ([`key_lines`]). A block of any other label is read, and so is a
/// public one whose body is cut by a line that is no base64 before a matching `-----END` line.
///
/// Linear: the body is read line by line and the walk stops at the first byte that is neither base64
/// nor a line break; no body or header line holds `-----BEGIN `, so walks from two headers never
/// cross.
fn pem_block_end(input: &[u8], at: usize) -> Option<PemEnd> {
    let label_start = at.saturating_add(PEM_BEGIN.len());
    if !input.get(at..)?.starts_with(PEM_BEGIN) {
        return None;
    }
    let label = pem_label(input.get(label_start..)?)?;
    if contains(label, b"PRIVATE") {
        return crate::formats::PrivateKeyBlock::block_end(input, at).map(PemEnd::Whole);
    }
    public_block_end(input, at).map(|(end, parts)| parts.map_or(PemEnd::Whole(end), PemEnd::Lines))
}

/// Where a whole image or certificate ends whose base64 is the word at `start`, after the marker of a diff
/// if there is one, and goes on in the next lines ([`blob`]).
fn wrapped_block_end(input: &[u8], start: usize) -> Option<usize> {
    let marked = matches!(input.get(start), Some(b'+' | b'-'));
    blob::end(input, start.saturating_add(usize::from(marked)), MAX_PEM_BLOCK)
}

/// Where a PEM block ends that the detector skips.
enum PemEnd {
    /// All of it is skipped.
    Whole(usize),
    /// Only its own part of each line is ([`key_lines::public_parts`]).
    Lines(Vec<Range<usize>>),
}

/// Where the public block ends that starts at `at`, and its own part of each line if they are not just bare
/// or indented ([`key_lines::public_parts`]).
pub(crate) fn public_block_end(input: &[u8], at: usize) -> Option<(usize, Option<Vec<Range<usize>>>)> {
    let label_start = at.saturating_add(PEM_BEGIN.len());
    let label = pem_label(input.get(label_start..)?)?;
    if !PUBLIC_PEM_LABELS.contains(&label) {
        return None;
    }
    let marked = matches!(at.checked_sub(1).and_then(|before| input.get(before)), Some(b'+' | b'-'));
    if !marked && let Some(end) = bare_block_end(input, at, label) {
        return Some((end, None));
    }
    let body = label_start.saturating_add(label.len()).saturating_add(PEM_DASHES.len());
    let end = key_lines::end(input, at, body, MAX_PEM_BLOCK)?;
    let whole = end.label == Some(label) && end.at <= at.saturating_add(MAX_PEM_BLOCK) && key_lines::is_on_each_side(input, &(at..end.at));
    let parts = whole.then(|| key_lines::public_parts(input, &(at..end.at))).flatten()?;
    Some((end.at, Some(parts)))
}

/// [`pem_block_end`] for a public block whose lines are bare or indented, through its END line.
fn bare_block_end(input: &[u8], at: usize, label: &[u8]) -> Option<usize> {
    let label_start = at.saturating_add(PEM_BEGIN.len());
    let limit = at.saturating_add(MAX_PEM_BLOCK).min(input.len());
    let mut pos = label_start.saturating_add(label.len()).saturating_add(PEM_DASHES.len());
    // Armor headers come right after the BEGIN line, before the body.
    let mut headers = true;
    loop {
        if pos >= limit {
            return None;
        }
        pos = line_break_end(input, pos)?;
        // A block may be indented, as in a YAML or Kotlin string.
        let indent = input.get(pos..limit)?.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        let line = pos.saturating_add(indent);
        if line >= limit {
            return None;
        }
        let rest = input.get(line..limit)?;
        if let Some(after) = rest.strip_prefix(PEM_END) {
            let end = line.saturating_add(PEM_END.len()).saturating_add(label.len()).saturating_add(PEM_DASHES.len());
            return (end <= limit && pem_label(after) == Some(label)).then_some(end);
        }
        if headers && let Some(len) = pem_header_len(rest) {
            pos = line.saturating_add(len);
            continue;
        }
        headers = false;
        let len = pem_body_line_len(rest)?;
        if line.saturating_add(len) >= limit {
            return None;
        }
        pos = line.saturating_add(len);
    }
}

/// Just past the line break at `at` (`\n`, `\r\n`, `\r`, or `\n` and `\r` escaped in a JSON or C
/// string), if there is one.
fn line_break_end(input: &[u8], at: usize) -> Option<usize> {
    match (input.get(at)?, input.get(at.saturating_add(1))) {
        (b'\r', Some(b'\n')) | (b'\\', Some(b'n' | b'r')) => Some(at.saturating_add(2)),
        (b'\n' | b'\r', _) => Some(at.saturating_add(1)),
        _ => None,
    }
}

/// The length of the PEM body line that starts `rest`, up to its line break: base64 and `=`, with
/// blanks only around it. None if the line holds anything else.
fn pem_body_line_len(rest: &[u8]) -> Option<usize> {
    let (mut content, mut gap) = (false, false);
    for (i, &b) in rest.iter().enumerate() {
        match b {
            b'\n' | b'\r' | b'\\' => return Some(i),
            b' ' | b'\t' => gap = content,
            _ if (is_base64(b) || b == b'=') && !gap => content = true,
            _ => return None,
        }
    }
    Some(rest.len())
}

/// The length of the armor header line that starts `rest` (`Name: value`, as `Version: GnuPG` or
/// `Comment: …`), up to its line break: at most [`PEM_HEADER_LIMIT`] bytes, with no `-----BEGIN `.
fn pem_header_len(rest: &[u8]) -> Option<usize> {
    let window = rest.get(..rest.len().min(PEM_HEADER_LIMIT.saturating_add(1)))?;
    let len = window.iter().position(|&b| matches!(b, b'\n' | b'\r' | b'\\')).unwrap_or(window.len());
    let line = window.get(..len)?;
    (len <= PEM_HEADER_LIMIT && is_pem_header(line) && !contains(line, PEM_BEGIN)).then_some(len)
}

/// A PEM or PGP armor header line: `Name: value`.
fn is_pem_header(line: &[u8]) -> bool {
    let name = line.iter().take_while(|&&b| b.is_ascii_alphanumeric() || b == b'-').count();
    name > 0 && line.get(name..).is_some_and(|rest| rest.starts_with(b": "))
}

/// Decodes the base64 (standard or url-safe) at the start of `bytes`, at most `max` characters.
fn base64_prefix(bytes: &[u8], max: usize) -> Vec<u8> {
    base64_decode(bytes, max, |_| true).0
}

/// Decodes the base64 at the start of `bytes`, at most `max` characters, while it decodes to text:
/// printable ASCII, whitespace, or any byte of a UTF-8 character. Random bytes stop it within a few
/// characters, as about one byte in ten is a control character. True with it if every character of
/// `bytes` was decoded.
fn base64_text(bytes: &[u8], max: usize) -> (Vec<u8>, bool) {
    base64_decode(bytes, max, |b| b.is_ascii_graphic() || b.is_ascii_whitespace() || b >= 0x80)
}

/// Decodes the base64 at the start of `bytes`, at most `max` characters, up to the first decoded
/// byte that is not `ok`. True with it if every character of `bytes` was decoded.
fn base64_decode(bytes: &[u8], max: usize, ok: fn(u8) -> bool) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes.iter().take(max) {
        let Some(v) = base64_value(b) else { return (out, false) };
        acc = acc.wrapping_shl(6) | u32::from(v);
        bits = bits.wrapping_add(6);
        if bits >= 8 {
            bits = bits.wrapping_sub(8);
            let byte = acc.wrapping_shr(bits).to_le_bytes()[0];
            if !ok(byte) {
                return (out, false);
            }
            out.push(byte);
            acc &= 1u32.wrapping_shl(bits).wrapping_sub(1);
        }
    }
    (out, bytes.len() <= max)
}

/// The six bits a character of base64 (standard or url-safe) stands for.
fn base64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(b.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(b.wrapping_sub(b'0').wrapping_add(52)),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// What base64 of PEM text holds.
enum Base64Pem {
    /// A private key header.
    Private,
    /// No private key header, and it decoded to text whole: the text.
    Text(Vec<u8>),
    /// No private key header in the part that decoded to text: the run is over
    /// [`BASE64_PEM_SCAN`] characters, or decodes to a byte that is no text.
    Cut,
}

/// For base64 of PEM text (as kubeconfig's `client-key-data:` and a Kubernetes secret's `tls.key:`
/// hold): whether a private key header is in it, anywhere in its first [`BASE64_PEM_SCAN`]
/// characters. So a bundle is a hit when its key comes after a certificate, after `EC PARAMETERS`
/// (`openssl ecparam -genkey`) or after `Bag Attributes` (`openssl pkcs12 -nodes`). Read for a run
/// that starts with `-----BEGIN` (`LS0tLS1CRUdJTi…`), which is [`Base64Pem::Text`] or
/// [`Base64Pem::Cut`] with no private key, and for any run too long to be read as a token, which is
/// None with no private key; None for any other run. Decoding stops at the first byte that is no
/// text, so random base64 costs a few characters.
fn base64_pem(bytes: &[u8]) -> Option<Base64Pem> {
    let pem = bytes.starts_with(BASE64_PEM);
    if !pem && bytes.len() <= MAX_TOKEN {
        return None;
    }
    if bytes.len() > MAX_BASE64_PEM_SPAN {
        return None;
    }
    let (text, whole) = base64_text(bytes, BASE64_PEM_SCAN);
    if contains(&text, b"PRIVATE KEY-----") || contains(&text, b"PRIVATE KEY BLOCK-----") {
        return Some(Base64Pem::Private);
    }
    pem.then_some(if whole { Base64Pem::Text(text) } else { Base64Pem::Cut })
}

/// An SSH public key's base64 (`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5…`, in `authorized_keys`,
/// `known_hosts`, `.pub` files): a length, then the key type's name.
fn is_ssh_public_key(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"AAAA") {
        return false;
    }
    let decoded = base64_prefix(bytes, 16);
    let name = decoded.get(4..).unwrap_or_default();
    name.starts_with(b"ssh-") || name.starts_with(b"ecdsa-") || name.starts_with(b"sk-")
}

// --- exclusions --------------------------------------------------------------------------------------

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
    excluded_body(body, candidate.charset)
        || hash_labeled(input, range.start, body)
        || input.get(..range.start).is_some_and(|before| before.ends_with(b";base64,"))
        || is_android_app_dir(input, &candidate.word, &range)
        || is_swift_symbol(input, &candidate.word, range.start)
}

/// The exclusions that need only the token itself.
fn excluded_body(body: &[u8], charset: Charset) -> bool {
    (charset == Charset::Hex && HASH_HEX_LENGTHS.contains(&body.len()))
        || after_hash_label(body)
        || is_uuid(body)
        || BLOB_PREFIXES.iter().any(|p| body.starts_with(p))
        || consecutive(body)
        || is_name(body)
        || wordy(body)
        || camel(body)
        || is_github_node_id(body)
        || is_bare_prefix(body)
}

/// The longest name part that may mix cases just for being [`wordy`] (`iPad`, `iPhone`, `macOS`).
const SHORT_PART: usize = 8;

/// One part of a name: in one case or capitalized (`inch`, `M4`, `8GB`, `Linux`), short and wordy
/// (`iPad`, `macOS`), or an identifier in camel case (`lmkPressureX8664Sha256`).
fn is_name_part(part: &[u8]) -> bool {
    let rest = part.get(1..).unwrap_or_default();
    !rest.iter().any(u8::is_ascii_uppercase)
        || !part.iter().any(u8::is_ascii_lowercase)
        || (part.len() <= SHORT_PART && wordy(part))
        || camel(part)
}

/// Words joined by `-`, `_` or `/`, each a name part: `v0-rust-Linux-x64-0a1b2c3d`,
/// `AR_x86_64_pc_windows_msvc`, `/api/v1/repos/OWNER/NAME`, `iPad-Pro-13-inch-M4-16GB`. A random
/// token with a separator has a part that mixes cases.
fn is_name(body: &[u8]) -> bool {
    body.iter().any(|&b| matches!(b, b'-' | b'_' | b'/')) && body.split(|&b| matches!(b, b'-' | b'_' | b'/')).all(is_name_part)
}

/// A word whose letters and digits are all names, joined by punctuation, with parts of three
/// characters or more on average: a path, a dotted name, a version, `key=value`
/// (`src/main/Foo2Bar.kt`, `com.example.v2.MainActivity`, `png.writeUInt32BE`, `v1.2.3-RC1`). A
/// random password's parts are short or mix cases.
fn structured(bytes: &[u8]) -> bool {
    let mut parts = 0usize;
    let mut alnum = 0usize;
    for part in bytes.split(|b| !b.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        if !is_identifier(part) {
            return false;
        }
        parts = parts.saturating_add(1);
        alnum = alnum.saturating_add(part.len());
    }
    alnum >= parts.saturating_mul(3)
}

/// Where the value starts, if `bytes` is a name, then `=` or `:`, then a value: `level=…`,
/// `--password=…`, `id:…`. The name starts with a letter (after any `-` or `$`) and is a name part.
fn assignment_value(bytes: &[u8]) -> Option<usize> {
    let sep = bytes.iter().position(|&b| b == b'=' || b == b':')?;
    let name = bytes.get(..sep)?;
    let name = name.get(name.iter().take_while(|&&b| b == b'-' || b == b'$').count()..)?;
    let ok = name.len() >= 2
        && name.first().is_some_and(u8::is_ascii_alphabetic)
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && name.split(|&b| matches!(b, b'_' | b'-' | b'.')).all(is_identifier);
    ok.then(|| sep.saturating_add(1))
}

/// A name part, a [`wordy`] one of any length, or one of few runs (`OkHttp`, `nowELAPSED`).
fn is_identifier(part: &[u8]) -> bool {
    is_name_part(part) || wordy(part) || alnum(part) >= runs(part).saturating_mul(3)
}

/// Mostly digits: coordinates, SVG path data, versions (`6m8-9.31V4h-4.69L12`). A random password is
/// mostly letters.
fn numeric(bytes: &[u8]) -> bool {
    bytes.iter().filter(|b| b.is_ascii_digit()).count().saturating_mul(2) >= alnum(bytes)
}

/// Text with percent escapes: `%20`, or two escapes or more (`CN=D-TRUST%20Root%20CA`).
fn percent_encoded(bytes: &[u8]) -> bool {
    let escapes = bytes.windows(3).filter(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()).count();
    escapes >= 2 || contains(bytes, b"%20")
}

/// A temporary file `mktemp` made: `tmp.` and its random suffix, at the end (`/tmp/tmp.81TwxkbMwl`).
fn is_mktemp(bytes: &[u8]) -> bool {
    let suffix = bytes.iter().rev().take_while(|b| b.is_ascii_alphanumeric()).count();
    (6..=16).contains(&suffix) && bytes.get(..bytes.len().saturating_sub(suffix)).is_some_and(|b| b.ends_with(b"tmp."))
}

/// True when at least 60% of the token's letters and digits are in words of three letters or
/// more: an optional capital, then lower case letters, with a vowel (`a`, `e`, `i`, `o`, `u`, `y`).
/// Names with digits (`protoViewerSha256Field`, `ed25519PublicKeyFromPem`) pass the other rules;
/// few random tokens are this wordy, fewer the longer they are (`wordy_and_camel_rarely_drop_a_random_token`).
fn wordy(body: &[u8]) -> bool {
    in_words(body, false).saturating_mul(10) >= alnum(body).saturating_mul(6)
}

/// How many of the token's letters are in words of three letters or more with a vowel; with `dense`,
/// only words in which at least a quarter of the letters are vowels (`Pressure`, `Sha`, not
/// `Xkwzsb`).
fn in_words(body: &[u8], dense: bool) -> usize {
    let mut in_words = 0usize;
    let mut at = 0;
    while at < body.len() {
        let cap = usize::from(body.get(at).is_some_and(u8::is_ascii_uppercase));
        let from = at.saturating_add(cap);
        let lower = body.get(from..).unwrap_or_default().iter().take_while(|b| b.is_ascii_lowercase()).count();
        let word = body.get(at..from.saturating_add(lower)).unwrap_or_default();
        let vowels = word.iter().filter(|b| b"aeiouyAEIOUY".contains(b)).count();
        if lower >= 2 && word.len() >= 3 && vowels > 0 && (!dense || vowels.saturating_mul(4) >= word.len()) {
            in_words = in_words.saturating_add(word.len());
        }
        at = at.saturating_add(word.len().max(1));
    }
    in_words
}

fn alnum(body: &[u8]) -> usize {
    body.iter().filter(|b| b.is_ascii_alphanumeric()).count()
}

/// An identifier in camel case with short parts and numbers (`lmkPressureX8664Sha256`,
/// `h264SpsProfileLevelId`): its runs (a lower case run with an optional capital, an upper case run,
/// a digit run) are three characters long or more on average, and at least 40% of its letters and
/// digits are in words with a vowel in every four letters. A random token switches case or class
/// about every other character, and its long lower case runs are short of vowels.
fn camel(body: &[u8]) -> bool {
    let alnum = alnum(body);
    alnum >= runs(body).saturating_mul(3) && in_words(body, true).saturating_mul(10) >= alnum.saturating_mul(4)
}

/// How many runs `body` has: lower case runs with an optional capital, upper case runs and digit
/// runs. `XMLHttp` is `XML` and `Http`: the last capital starts a word.
fn runs(body: &[u8]) -> usize {
    let run = |from: usize, pred: fn(&u8) -> bool| body.get(from..).unwrap_or_default().iter().take_while(|b| pred(b)).count();
    let mut runs = 0usize;
    let mut at = 0;
    while let Some(&b) = body.get(at) {
        let len = if b.is_ascii_uppercase() {
            let upper = run(at, u8::is_ascii_uppercase);
            match (upper, run(at.saturating_add(upper), u8::is_ascii_lowercase)) {
                (1, lower) => upper.saturating_add(lower),
                (_, 0) => upper,
                _ => upper.saturating_sub(1),
            }
        } else if b.is_ascii_lowercase() {
            run(at, u8::is_ascii_lowercase)
        } else if b.is_ascii_digit() {
            run(at, u8::is_ascii_digit)
        } else {
            at = at.saturating_add(1);
            continue;
        };
        runs = runs.saturating_add(1);
        at = at.saturating_add(len.max(1));
    }
    runs.max(1)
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

/// A digest with a hash name and `-`, `:` or `=` as its prefix (`sha512-…`, `h1:…`).
fn after_hash_label(body: &[u8]) -> bool {
    HASH_LABELS.iter().any(|label| {
        body.len() >= label.len()
            && body.get(..label.len()).is_some_and(|name| name.eq_ignore_ascii_case(label))
            && matches!(body.get(label.len()), Some(b'-' | b':' | b'='))
    })
}

/// A digest after a hash name and `:` or `=` (`sha256:…`, `h1:…`), or with one as its prefix.
fn hash_labeled(input: &[u8], start: usize, body: &[u8]) -> bool {
    if after_hash_label(body) {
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

/// The longest path segment looked at around a token for [`is_android_app_dir`].
const MAX_SEGMENT: usize = 128;

/// The `/`-separated segment of `word` around `range`, if it is at most [`MAX_SEGMENT`] bytes.
fn segment(input: &[u8], word: &Range<usize>, range: &Range<usize>) -> Option<Range<usize>> {
    let before = input.get(word.start..range.start)?;
    let back = before.iter().rev().take(MAX_SEGMENT).take_while(|&&b| b != b'/').count();
    let after = input.get(range.end..word.end)?;
    let ahead = after.iter().take(MAX_SEGMENT).take_while(|&&b| b != b'/').count();
    let segment = range.start.saturating_sub(back)..range.end.saturating_add(ahead);
    (segment.len() <= MAX_SEGMENT).then_some(segment)
}

/// An Android app directory, `/data/app/~~<base64>==/<package>-<base64>==/`: random by design, no
/// secret.
fn is_android_app_dir(input: &[u8], word: &Range<usize>, range: &Range<usize>) -> bool {
    let Some(seg) = segment(input, word, range) else { return false };
    let bytes = input.get(seg.clone()).unwrap_or_default();
    if bytes.starts_with(b"~~") && bytes.ends_with(b"==") {
        return true;
    }
    if !bytes.ends_with(b"==") || seg.start <= word.start.saturating_add(1) {
        return false;
    }
    let slash = seg.start.saturating_sub(1);
    let prev = segment(input, word, &(slash..slash)).and_then(|p| input.get(p.start..slash));
    prev.is_some_and(|p| p.starts_with(b"~~") && p.ends_with(b"=="))
}

/// The longest Swift mangled symbol read as one.
const MAX_SYMBOL: usize = 1024;

/// A Swift mangled symbol: a token right after `$s` or `$S` and a digit (`$s10Foundation3URLV…`), up
/// to the end of the word, or a whole word that starts with `$s`, `_$s`, `_T0` or `_Tt`
/// (`_TtC7SwiftUI…`). Either way the symbol is all letters, digits, `_` and `$`, so a word such as
/// `$STORE=<token>` or `$Session/<token>` is read as usual.
fn is_swift_symbol(input: &[u8], word: &Range<usize>, start: usize) -> bool {
    let after_dollar = start.checked_sub(1).is_some_and(|d| input.get(d) == Some(&b'$'))
        && matches!(input.get(start), Some(b's' | b'S'))
        && input.get(start.saturating_add(1)).is_some_and(u8::is_ascii_digit)
        && input.get(start.saturating_sub(1)..word.end).is_some_and(is_mangled);
    let word = input.get(word.clone()).unwrap_or_default();
    after_dollar || ([&b"$s"[..], b"$S", b"_$s", b"_$S", b"_T0", b"_Tt"].iter().any(|p| word.starts_with(p)) && is_mangled(word))
}

/// The shape of a mangled symbol: at most [`MAX_SYMBOL`] letters, digits, `_` and `$`.
fn is_mangled(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_SYMBOL && bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

#[cfg(test)]
mod tests;

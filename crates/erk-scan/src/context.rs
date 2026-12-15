//! Detectors that find a secret by where it sits rather than by its shape: the value of a key with a
//! secret-like name (`password=…`, `"token": "…"`, `api_key: …`), the credentials of an
//! `Authorization` or API key header, a session cookie, the password in a URL or a database
//! connection string. Each hit covers the value only, so redaction keeps the key:
//! `password=[ERK:secret-assignment]`.
//!
//! Three engines do the parsing, and each detector runs one and keeps the hits of its own kind:
//!
//! - [`assignments`] walks every word that could be a key, keeps those with a secret-like name
//!   ([`KeyInfo`]) and sorts each assignment into one [`Syntax`] by its punctuation and its place on
//!   the line: a quoted key (`json-secret`), a `password=` next to other connection string keys
//!   (`connection-string-password`), a key at the start of a line followed by `: ` (`yaml-secret`),
//!   a shell variable name at the start of a line followed by `=` (`env-secret`), anything else
//!   (`secret-assignment`). Each syntax reads its value its own way (quotes, escapes, line ends).
//! - [`headers`] finds HTTP header names and reads the value after the colon.
//! - [`urls`] finds `scheme://user:password@host` and takes the password.
//!
//! False positives are held down by (all in `README.md`): the key's last word must be a secret word
//! (`password_hint`, `passwordless`, `token_count`, `max_tokens` and `eos_token` are not secret
//! keys); placeholders, references and empty values are no hit ([`is_placeholder`]); an unquoted
//! value that is a call or an index (`getpass()`, `env["X"]`) or names the key again
//! (`args.password`) is code, no hit; an unquoted value after `key:` with more words after it on
//! the line is prose, no hit.
//!
//! Scanning is linear: every engine moves forward only, resumes after each value it read, and the
//! longest search (a quoted value that may span lines) ends at the next quote of its kind, which
//! the next quoted value starts with, or after [`MAX_QUOTED`] bytes.

use std::ops::Range;

use crate::detect::{Detector, Hits};
use crate::report::{Kind, KindName};

macro_rules! kinds {
    ($($ty:ident $name:literal,)+) => {
        $(
            pub(crate) struct $ty;
            impl KindName for $ty {
                const NAME: &'static str = $name;
            }
        )+
    };
}

// One kind per context; keep the README table in step (a test checks it).
kinds! {
    ApiKeyHeader "api-key-header",
    AuthorizationHeader "authorization-header",
    ConnectionStringPassword "connection-string-password",
    EnvSecret "env-secret",
    JsonSecret "json-secret",
    SecretAssignment "secret-assignment",
    SessionCookie "session-cookie",
    UrlPassword "url-password",
    YamlSecret "yaml-secret",
}

/// Every context detector. Headers and URLs come before the assignments, so where both find the
/// same value the more specific kind names the finding.
pub(crate) fn detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(Header(HeaderKind::Authorization)),
        Box::new(Header(HeaderKind::ApiKey)),
        Box::new(Header(HeaderKind::Cookie)),
        Box::new(Url),
        Box::new(ConnectionString),
        Box::new(Assignment(Syntax::Json)),
        Box::new(Assignment(Syntax::Yaml)),
        Box::new(Assignment(Syntax::Env)),
        Box::new(Assignment(Syntax::Generic)),
    ]
}

/// The longest key followed; a longer word is no key.
const MAX_KEY: usize = 128;
/// The longest quoted value that may span lines; one not closed within it is read to its line end.
const MAX_QUOTED: usize = 64 * 1024;
/// The longest URL scheme followed back from `://`.
const MAX_SCHEME: usize = 32;

const QUOTES: &[u8] = b"\"'`";

fn get(input: &[u8], i: usize) -> Option<u8> {
    input.get(i).copied()
}

fn before(input: &[u8], i: usize) -> Option<u8> {
    i.checked_sub(1).and_then(|p| get(input, p))
}

/// A byte of a key: a letter, a digit, `_`, `.` or `-`.
fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_line_end(b: u8) -> bool {
    b == b'\r' || b == b'\n'
}

/// The first position at or after `at` that does not satisfy `pred`.
fn skip(input: &[u8], at: usize, pred: impl Fn(u8) -> bool) -> usize {
    let run = input.get(at..).unwrap_or_default().iter().take_while(|&&b| pred(b)).count();
    at.saturating_add(run)
}

fn skip_blank(input: &[u8], at: usize) -> usize {
    skip(input, at, is_blank)
}

/// The position of the `\n` that ends the line holding `at`, or the input's end.
fn line_end(input: &[u8], at: usize) -> usize {
    skip(input, at, |b| b != b'\n')
}

/// `range` without trailing blanks and `\r`.
fn trim_end(input: &[u8], range: Range<usize>) -> Range<usize> {
    let mut end = range.end.min(input.len());
    while end > range.start && before(input, end).is_some_and(|b| is_blank(b) || b == b'\r') {
        end = end.saturating_sub(1);
    }
    range.start..end
}

/// The first key word starting at or after `from`: a run of key bytes not preceded by one.
fn next_token(input: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let offset = input.get(at..)?.iter().position(|&b| is_key_byte(b))?;
        let start = at.saturating_add(offset);
        if !before(input, start).is_some_and(is_key_byte) {
            return Some(start);
        }
        at = skip(input, start, is_key_byte);
    }
}

/// The start of the key in the word at `start..end`: past the letter of a `\\n`, `\\r` or `\\t` escape
/// when the word follows a backslash, as a key on the next line of a JSON string does
/// (`"…\\npassword=…"`).
fn after_escape(input: &[u8], start: usize, end: usize) -> usize {
    let escaped = before(input, start) == Some(b'\\') && matches!(get(input, start), Some(b'n' | b'r' | b't'));
    if escaped && end > start.saturating_add(1) { start.saturating_add(1) } else { start }
}

/// A value's range when it is a hit, and where scanning resumes.
type Value = (Option<Range<usize>>, usize);

/// `range` if it holds a value worth redacting: not empty and not a placeholder.
fn accept(input: &[u8], range: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(range.clone())?;
    (!value.is_empty() && !is_placeholder(value)).then_some(range)
}

/// Values that stand for a secret rather than being one.
const PLACEHOLDER_WORDS: &[&[u8]] = &[
    b"...",
    b"<redacted>",
    b"[redacted]",
    b"change-me",
    b"change_me",
    b"changeme",
    b"example",
    b"false",
    b"nil",
    b"none",
    b"null",
    b"passwd",
    b"password",
    b"placeholder",
    b"redacted",
    b"secret",
    b"token",
    b"true",
    b"undefined",
    b"~",
];

/// True for a value that is a placeholder, a reference to a secret kept elsewhere, or a mask, not a
/// secret: one of [`PLACEHOLDER_WORDS`] (any case); erk's own `[ERK:…]` (so redacting twice changes
/// nothing); a variable (`$NAME`, `${NAME}`, `$(cmd)`); a template (`{{ x }}`, `{% x %}`, `%(x)s`,
/// `%s`, `#{x}`, `<%= x %>`); a whole value in angle brackets (`<password>`); `your_…`/`your-…`; or
/// one repeated mask character (`****`, `xxxx`, `....`).
fn is_placeholder(value: &[u8]) -> bool {
    let lower = value.to_ascii_lowercase();
    let (first, second) = (lower.first().copied(), lower.get(1).copied());
    PLACEHOLDER_WORDS.contains(&lower.as_slice())
        || lower.is_empty()
        || value.starts_with(b"[ERK:")
        || (first == Some(b'$') && second.is_some_and(|b| b == b'{' || b == b'(' || b == b'_' || b.is_ascii_alphabetic()))
        || [b"{{".as_slice(), b"{%", b"%(", b"#{", b"<%"].iter().any(|p| lower.starts_with(p))
        || lower == b"%s"
        || (lower.len() >= 2 && first == Some(b'<') && lower.last() == Some(&b'>'))
        || lower.starts_with(b"your_")
        || lower.starts_with(b"your-")
        || first.is_some_and(|f| b"*x.#".contains(&f) && lower.iter().all(|&b| b == f))
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// What a key word says about its value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KeyInfo {
    /// The key's last word is a secret word, so its value is a secret.
    secret: bool,
    /// The key is `password`, `passwd` or `pwd`: a password in a connection string.
    dsn_password: bool,
    /// The key's last word, lowercase.
    last: String,
}

/// Last words that are secret by themselves.
const SECRET_WORDS: &[&str] = &["passphrase", "passwd", "password", "secret", "token"];
/// Last words that are secret after another word only: `DB_PASS`, `MYSQL_PWD` (`PWD` alone is the
/// working directory).
const SECRET_AFTER_A_WORD: &[&str] = &["pass", "pwd"];
/// Words that make a following `key` a secret: `api_key`, `secretKey`, `PRIVATE-KEY`.
const KEY_QUALIFIERS: &[&str] =
    &["access", "account", "api", "app", "auth", "client", "encryption", "master", "private", "secret", "signing"];
/// One-word keys ending like a secret word: `PGPASSWORD`, `clientsecret`, `apikey`, `authtoken`.
const SECRET_SUFFIXES: &[&str] = &["accesskey", "apikey", "passwd", "password", "privatekey", "secret", "secretkey", "token"];
/// Words before `token` that make it no secret: pagination cursors, cancellation, tokenizer
/// configuration (`eos_token: "</s>"`) and counts.
const NOT_SECRET_TOKENS: &[&str] = &[
    "bos",
    "cancel",
    "cancellation",
    "cls",
    "completion",
    "continuation",
    "end",
    "eos",
    "input",
    "mask",
    "max",
    "min",
    "next",
    "num",
    "output",
    "pad",
    "page",
    "pagination",
    "prompt",
    "sep",
    "special",
    "start",
    "stop",
    "sync",
    "total",
    "unk",
];

/// The words of a key, lowercase: split at bytes other than letters and digits and at camel case
/// (`clientSecret` → `client`, `secret`; `APIKey` → `api`, `key`).
fn words(key: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    for (i, &b) in key.iter().enumerate() {
        if !b.is_ascii_alphanumeric() {
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            continue;
        }
        let prev = i.checked_sub(1).and_then(|p| key.get(p)).copied();
        let next = key.get(i.saturating_add(1)).copied();
        let camel = b.is_ascii_uppercase()
            && prev.is_some_and(|p| {
                p.is_ascii_lowercase() || p.is_ascii_digit() || (p.is_ascii_uppercase() && next.is_some_and(|n| n.is_ascii_lowercase()))
            });
        if camel && !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        word.push(char::from(b.to_ascii_lowercase()));
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// A cheap first filter: `key` has a secret word somewhere in it, in any case.
fn mentions_secret(key: &[u8]) -> bool {
    [b"pass".as_slice(), b"pwd", b"secret", b"token", b"key"].iter().any(|n| key.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
}

/// What `key` says about its value, or `None` when it is no key worth reading.
fn key_info(key: &[u8]) -> Option<KeyInfo> {
    if key.len() > MAX_KEY || !mentions_secret(key) {
        return None;
    }
    let lower = key.to_ascii_lowercase();
    let dsn_password = [b"password".as_slice(), b"passwd", b"pwd"].contains(&lower.as_slice());
    let words = words(key);
    let last = words.last()?.as_str();
    let prev = words.len().checked_sub(2).and_then(|i| words.get(i)).map_or("", String::as_str);
    let secret = if SECRET_WORDS.contains(&last) {
        !(last == "token" && NOT_SECRET_TOKENS.contains(&prev))
    } else if SECRET_AFTER_A_WORD.contains(&last) {
        !prev.is_empty()
    } else if last == "key" {
        KEY_QUALIFIERS.contains(&prev)
    } else {
        SECRET_SUFFIXES.iter().any(|s| last.len() > s.len() && last.ends_with(s))
            && !NOT_SECRET_TOKENS.iter().any(|p| last.strip_suffix("token") == Some(p))
    };
    (secret || dsn_password).then(|| KeyInfo { secret, dsn_password, last: last.to_owned() })
}

// ---------------------------------------------------------------------------------------------
// Assignments: key=value, key: value, .env, JSON, YAML, connection string key=value pairs
// ---------------------------------------------------------------------------------------------

/// How an assignment is written; each is one detector's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Syntax {
    /// A quoted key, `:` (or `=`, `=>`) and a quoted value: JSON, and JS or Python literals.
    Json,
    /// `password=` (or `pwd=`) on a line with other connection string keys (`host=`, `server=`).
    Dsn,
    /// A key at the start of a line or list item, then `: ` or a line end.
    Yaml,
    /// A shell variable name at the start of a line (or after `export `), then `=`.
    Env,
    /// Any other `key=value`, `key: value`, `key := value` or `key => value`.
    Generic,
}

/// A detector of the assignments of one syntax.
struct Assignment(Syntax);

impl Detector for Assignment {
    fn kind(&self) -> Kind {
        match self.0 {
            Syntax::Json => Kind::of::<JsonSecret>(),
            Syntax::Dsn => Kind::of::<ConnectionStringPassword>(),
            Syntax::Yaml => Kind::of::<YamlSecret>(),
            Syntax::Env => Kind::of::<EnvSecret>(),
            Syntax::Generic => Kind::of::<SecretAssignment>(),
        }
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        assignments(input, self.0, hits);
    }
}

/// One assignment of a secret-like key.
struct Found {
    syntax: Syntax,
    value: Option<Range<usize>>,
    resume: usize,
}

/// Pushes the value of each assignment of syntax `want`. Stops only once a hit was refused.
fn assignments(input: &[u8], want: Syntax, hits: &mut Hits) {
    let mut lines = DsnLines::default();
    let mut at = 0;
    while at < input.len() && !hits.overflowed() {
        let Some(token) = next_token(input, at) else { return };
        let end = skip(input, token, is_key_byte);
        at = end;
        let start = after_escape(input, token, end);
        let Some(key) = input.get(start..end).and_then(key_info) else { continue };
        if let Some(found) = assignment(input, start..end, &key, &mut lines) {
            at = at.max(found.resume);
            if found.syntax == want
                && let Some(value) = found.value
            {
                hits.push(value);
            }
        }
    }
}

/// What separates a key from its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sep {
    Colon,
    Equals,
}

/// The separator at `at` and the position after it. `==`, `=~`, `::` and `://` are none.
fn separator(input: &[u8], at: usize) -> Option<(Sep, usize)> {
    let next = get(input, at.saturating_add(1));
    match get(input, at)? {
        b':' if next == Some(b'=') => Some((Sep::Equals, at.saturating_add(2))),
        b':' if matches!(next, Some(b':' | b'/')) => None,
        b':' => Some((Sep::Colon, at.saturating_add(1))),
        b'=' if next == Some(b'>') => Some((Sep::Equals, at.saturating_add(2))),
        b'=' if matches!(next, Some(b'=' | b'~')) => None,
        b'=' => Some((Sep::Equals, at.saturating_add(1))),
        _ => None,
    }
}

/// What comes before a key on its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lead {
    /// Only indentation; `column` is the key's offset in the line.
    LineStart {
        column: usize,
    },
    /// A YAML list item: indentation, `-` and a blank.
    ListItem {
        column: usize,
    },
    /// `export ` at the start of the line.
    Export,
    Other,
}

fn at_line_start(input: &[u8], at: usize) -> bool {
    before(input, at).is_none_or(|b| b == b'\n')
}

/// The start of the blanks that end just before `at`.
fn blanks_before(input: &[u8], at: usize) -> usize {
    let mut start = at;
    while before(input, start).is_some_and(is_blank) {
        start = start.saturating_sub(1);
    }
    start
}

fn lead(input: &[u8], start: usize) -> Lead {
    let b = blanks_before(input, start);
    if at_line_start(input, b) {
        return Lead::LineStart { column: start.saturating_sub(b) };
    }
    if b < start {
        if before(input, b) == Some(b'-') {
            let dash = b.saturating_sub(1);
            let line = blanks_before(input, dash);
            if at_line_start(input, line) {
                return Lead::ListItem { column: start.saturating_sub(line) };
            }
        }
        let word = b.saturating_sub(b"export".len());
        if input.get(word..b) == Some(b"export") && at_line_start(input, blanks_before(input, word)) {
            return Lead::Export;
        }
    }
    Lead::Other
}

/// A shell variable name: a letter or `_`, then letters, digits and `_`.
fn is_env_name(key: &[u8]) -> bool {
    key.first().is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_') && key.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The assignment whose key is at `key`, if there is one.
fn assignment(input: &[u8], key: Range<usize>, info: &KeyInfo, lines: &mut DsnLines) -> Option<Found> {
    let (start, end) = (key.start, key.end);
    if before(input, start).is_some_and(|q| QUOTES.contains(&q) && get(input, end) == Some(q)) {
        // A quoted key: `"password": "…"`. (A quote before a key and none after it, as in
        // `"password=…"`, starts a string the assignment is inside of.)
        if !info.secret {
            return None;
        }
        let (_, after) = separator(input, skip_blank(input, end.saturating_add(1)))?;
        let v = skip(input, after, |b| b.is_ascii_whitespace());
        let (value, resume) = match get(input, v) {
            Some(q) if QUOTES.contains(&q) => quoted_value(input, v, Escape::Backslash, q == b'`'),
            _ => (None, after),
        };
        return Some(Found { syntax: Syntax::Json, value, resume });
    }
    if start >= 2 && input.get(start.saturating_sub(2)..start) == Some(b"\\\"") && input.get(end..end.saturating_add(2)) == Some(b"\\\"") {
        // JSON inside a JSON string: `{\"password\":\"…\"}`.
        if !info.secret {
            return None;
        }
        let (_, after) = separator(input, skip_blank(input, end.saturating_add(2)))?;
        let v = skip_blank(input, after);
        if input.get(v..v.saturating_add(2)) != Some(b"\\\"") {
            return Some(Found { syntax: Syntax::Json, value: None, resume: after });
        }
        let (value, resume) = escaped_quoted_value(input, v.saturating_add(2));
        return Some(Found { syntax: Syntax::Json, value, resume });
    }
    let lead = lead(input, start);
    if let Lead::LineStart { column } | Lead::ListItem { column } = lead
        && get(input, end) == Some(b':')
        && get(input, end.saturating_add(1)).is_none_or(|b| is_blank(b) || is_line_end(b))
    {
        if !info.secret {
            return None;
        }
        let (value, resume) = yaml_value(input, end.saturating_add(1), column);
        return Some(Found { syntax: Syntax::Yaml, value, resume });
    }
    let p = skip_blank(input, end);
    let (sep, after) = separator(input, p)?;
    // After a bare `=` the value starts at once: `password= user=bob` has an empty password. After
    // a spaced one (`password = x`) or a colon, blanks come first.
    let v = if p > end || sep == Sep::Colon { skip_blank(input, after) } else { after };
    if sep == Sep::Equals && info.dsn_password && lines.is_dsn(input, start) {
        let (value, resume) = dsn_value(input, v);
        return Some(Found { syntax: Syntax::Dsn, value, resume });
    }
    if !info.secret {
        return None;
    }
    let plain_equals = p == end && get(input, p) == Some(b'=') && after == p.saturating_add(1);
    if plain_equals && matches!(lead, Lead::LineStart { .. } | Lead::Export) && input.get(start..end).is_some_and(is_env_name) {
        let (value, resume) = env_value(input, after);
        return Some(Found { syntax: Syntax::Env, value, resume });
    }
    // `key:value` with nothing between is a URL, a URN or a `user:password` pair, not this.
    if sep == Sep::Colon && !get(input, after).is_some_and(|b| is_blank(b) || QUOTES.contains(&b)) {
        return None;
    }
    let (value, resume) = generic_value(input, v, sep, &info.last);
    Some(Found { syntax: Syntax::Generic, value, resume })
}

/// How a quoted value escapes its quote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Escape {
    /// `\"`, `\\`: JSON, YAML double quotes, shell double quotes, most languages.
    Backslash,
    /// `''`: YAML single quotes.
    Doubling,
    /// None: shell single quotes.
    None,
}

/// A quoted value: the range inside the quotes, the position after the closing quote, and whether
/// there was one.
struct Quoted {
    inner: Range<usize>,
    end: usize,
    closed: bool,
}

/// Reads the quoted value whose opening quote is at `open`. A value that may not span lines stops
/// at a line end, unclosed; one that may stops after [`MAX_QUOTED`] bytes.
fn quoted(input: &[u8], open: usize, escape: Escape, multiline: bool) -> Quoted {
    let quote = get(input, open).unwrap_or(b'"');
    let first = open.saturating_add(1);
    let limit = first.saturating_add(MAX_QUOTED).min(input.len());
    let mut at = first;
    while at < limit {
        match get(input, at) {
            Some(b) if b == quote => {
                if escape == Escape::Doubling && get(input, at.saturating_add(1)) == Some(quote) {
                    at = at.saturating_add(2);
                    continue;
                }
                return Quoted { inner: first..at, end: at.saturating_add(1), closed: true };
            }
            Some(b'\\') if escape == Escape::Backslash => at = at.saturating_add(2),
            Some(b'\n') if !multiline => break,
            _ => at = at.saturating_add(1),
        }
    }
    Quoted { inner: first..at.min(input.len()), end: at.min(input.len()), closed: false }
}

/// A quoted value as a hit: the inside of the quotes or, with no closing quote (a line cut off), the
/// rest of the line after the opening quote.
fn quoted_value(input: &[u8], open: usize, escape: Escape, multiline: bool) -> Value {
    let q = quoted(input, open, escape, multiline);
    if q.closed {
        return (accept(input, q.inner), q.end);
    }
    let first = open.saturating_add(1);
    let end = line_end(input, first);
    (accept(input, trim_end(input, first..end)), end)
}

/// A string inside a JSON string, from `first` (after its escaped opening quote) to the next `\\"`
/// that no inner backslash (`\\\\`) escapes. One line; with no closing `\\"` it is no hit.
fn escaped_quoted_value(input: &[u8], first: usize) -> Value {
    let mut at = first;
    while let Some(b) = get(input, at) {
        match (b, get(input, at.saturating_add(1))) {
            (b'\\', Some(b'"')) => return (accept(input, first..at), at.saturating_add(2)),
            (b'\\', Some(b'\\')) => {
                // A backslash of the inner string: the character after it is part of the value.
                at = at.saturating_add(2);
                at = at.saturating_add(if get(input, at) == Some(b'\\') { 2 } else { 1 });
            }
            (b'\\', _) => at = at.saturating_add(2),
            (b'\n', _) => break,
            _ => at = at.saturating_add(1),
        }
    }
    (None, at.min(input.len()))
}

/// A shell or `.env` value: double quotes (backslash escapes, may span lines), single quotes (no
/// escapes, may span lines), or a word that ends at an unescaped blank or line end; `\` at a line
/// end continues the word on the next line. Backticks and `$(…)` run a command: no hit.
fn env_value(input: &[u8], v: usize) -> Value {
    match get(input, v) {
        Some(b'"') => quoted_value(input, v, Escape::Backslash, true),
        Some(b'\'') => quoted_value(input, v, Escape::None, true),
        Some(b'`' | b'#') => (None, v.saturating_add(1)),
        _ => {
            let mut at = v;
            while let Some(b) = get(input, at) {
                match b {
                    b'\\' => {
                        let crlf = get(input, at.saturating_add(1)) == Some(b'\r') && get(input, at.saturating_add(2)) == Some(b'\n');
                        at = at.saturating_add(if crlf { 3 } else { 2 });
                    }
                    b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b'`' => break,
                    _ => at = at.saturating_add(1),
                }
            }
            let end = at.min(input.len());
            if get(input, v) == Some(b'$') && get(input, v.saturating_add(1)) == Some(b'(') {
                return (None, end);
            }
            (accept(input, v..end), end)
        }
    }
}

/// A YAML value after `key:`. Block scalars (`|`, `>`) span the following lines indented more than
/// the key; quoted scalars may span lines; a plain scalar is the rest of the line before a ` #`
/// comment and is no hit if it has a blank inside (prose looks like that, secrets do not). Aliases
/// (`*x`) and flow collections (`{`, `[`) are no hit; a tag or anchor (`!x`, `&x`) is skipped.
fn yaml_value(input: &[u8], after: usize, column: usize) -> Value {
    let mut v = skip_blank(input, after);
    for _ in 0..2 {
        if matches!(get(input, v), Some(b'!' | b'&')) {
            v = skip_blank(input, skip(input, v, |b| !b.is_ascii_whitespace()));
        }
    }
    match get(input, v) {
        None | Some(b'\r' | b'\n' | b'#') => (None, v),
        Some(b'|' | b'>') => block_scalar(input, v, column).unwrap_or_else(|| yaml_plain(input, v)),
        Some(b'"') => quoted_value(input, v, Escape::Backslash, true),
        Some(b'\'') => quoted_value(input, v, Escape::Doubling, true),
        Some(b'*' | b'{' | b'[') => (None, v.saturating_add(1)),
        Some(_) => yaml_plain(input, v),
    }
}

fn yaml_plain(input: &[u8], v: usize) -> Value {
    let end = line_end(input, v);
    let line = input.get(v..end).unwrap_or_default();
    let comment = line.windows(2).position(|w| matches!(w, [b' ' | b'\t', b'#'])).map_or(end, |c| v.saturating_add(c));
    let range = trim_end(input, v..comment);
    let prose = input.get(range.clone()).is_some_and(|value| value.iter().any(|&b| is_blank(b)));
    (if prose { None } else { accept(input, range) }, end)
}

/// A block scalar whose `|` or `>` is at `v`: the lines after it that are blank or indented more
/// than `column`, from the first content byte to the end of the last line with content. `None` if
/// `v` starts no block scalar header.
fn block_scalar(input: &[u8], v: usize, column: usize) -> Option<Value> {
    let mut h = skip(input, v.saturating_add(1), |b| b == b'+' || b == b'-' || b.is_ascii_digit());
    h = skip_blank(input, h);
    if get(input, h) == Some(b'#') {
        h = line_end(input, h);
    }
    if !get(input, h).is_none_or(is_line_end) {
        return None;
    }
    let header_end = line_end(input, h);
    let mut line = header_end.saturating_add(1);
    let (mut first, mut last) = (None, header_end);
    while line < input.len() {
        let content = skip(input, line, |b| b == b' ');
        let end = line_end(input, line);
        let text = trim_end(input, content..end);
        if !text.is_empty() {
            if content.saturating_sub(line) <= column {
                break;
            }
            first.get_or_insert(content);
            last = text.end;
        }
        line = end.saturating_add(1);
    }
    Some(match first {
        Some(first) => (accept(input, trim_end(input, first..last)), last),
        None => (None, header_end),
    })
}

/// A connection string value at `v`: quoted (backslash escapes, one line) or up to a blank, `;` or quote.
fn dsn_value(input: &[u8], v: usize) -> Value {
    if let Some(b'\'' | b'"') = get(input, v) {
        return quoted_value(input, v, Escape::Backslash, false);
    }
    let end = skip(input, v, |b| !b.is_ascii_whitespace() && !b";\"'`\\".contains(&b));
    (accept(input, v..end), end)
}

/// Bytes that end an unquoted value in a generic assignment.
const GENERIC_STOP: &[u8] = b",;&\"'`<>(){}[]\\";

/// A generic value at `v`: quoted (backslash escapes; one line, but backticks may span lines) or a run of
/// bytes up to a blank or [`GENERIC_STOP`]. An unquoted run is no hit when it is code (followed by
/// `(`, `[` or `{`; or ending in the key's own last word, as in `args.password`) or, after a colon,
/// when more words follow it on the line (prose).
fn generic_value(input: &[u8], v: usize, sep: Sep, key_last: &str) -> Value {
    match get(input, v) {
        Some(q) if QUOTES.contains(&q) => quoted_value(input, v, Escape::Backslash, q == b'`'),
        _ => {
            let end = skip(input, v, |b| !b.is_ascii_whitespace() && !GENERIC_STOP.contains(&b));
            if end == v || matches!(get(input, end), Some(b'(' | b'[' | b'{')) {
                return (None, end);
            }
            if sep == Sep::Colon && !get(input, skip_blank(input, end)).is_none_or(|b| b"\r\n,;)]}".contains(&b)) {
                return (None, end);
            }
            let value = input.get(v..end).unwrap_or_default();
            let names_the_key = value.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
                && words(value).last().is_some_and(|w| w == key_last);
            (if names_the_key { None } else { accept(input, v..end) }, end)
        }
    }
}

/// Keys that mark a line as a connection string (libpq `host=… dbname=…`, ADO.NET and ODBC
/// `Server=…;Database=…`), so a `password=` on it is a connection string's.
const DSN_KEYS: &[&[u8]] = &[b"catalog", b"database", b"dbname", b"host", b"hostaddr", b"port", b"server", b"source", b"sslmode", b"uid"];

/// Whether the line holding a position is a connection string, cached per line. Positions asked
/// about only grow, so each line is read once.
#[derive(Default)]
struct DsnLines {
    start: usize,
    end: usize,
    dsn: bool,
}

impl DsnLines {
    fn is_dsn(&mut self, input: &[u8], at: usize) -> bool {
        if !(self.start <= at && at < self.end) {
            let floor = self.end.min(at);
            let start = input
                .get(floor..at)
                .and_then(|s| s.iter().rposition(|&b| b == b'\n'))
                .map_or(floor, |p| floor.saturating_add(p).saturating_add(1));
            self.start = start;
            self.end = line_end(input, at);
            self.dsn = has_dsn_key(input, start..self.end);
        }
        self.dsn
    }
}

fn has_dsn_key(input: &[u8], line: Range<usize>) -> bool {
    // Only up to the line end, so the search for the next word never reads past it.
    let input = input.get(..line.end).unwrap_or(input);
    let mut at = line.start;
    while let Some(start) = next_token(input, at) {
        let end = skip(input, start, is_key_byte);
        at = end;
        let key = input.get(start..end).unwrap_or_default().to_ascii_lowercase();
        if DSN_KEYS.contains(&key.as_slice()) && matches!(separator(input, skip_blank(input, end)), Some((Sep::Equals, _))) {
            return true;
        }
    }
    false
}

/// Finds `password=` in connection strings and the password of database and broker URLs.
struct ConnectionString;

impl Detector for ConnectionString {
    fn kind(&self) -> Kind {
        Kind::of::<ConnectionStringPassword>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        urls(input, true, hits);
        assignments(input, Syntax::Dsn, hits);
    }
}

// ---------------------------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------------------------

/// URL schemes of databases and brokers; the password in one is a `connection-string-password`.
const DB_SCHEMES: &[&[u8]] = &[
    b"amqp",
    b"amqps",
    b"clickhouse",
    b"cockroachdb",
    b"couchdb",
    b"mariadb",
    b"memcached",
    b"mongodb",
    b"mssql",
    b"mysql",
    b"nats",
    b"neo4j",
    b"oracle",
    b"postgres",
    b"postgresql",
    b"redis",
    b"rediss",
    b"sqlserver",
];

/// Bytes that end a URL's authority (`user:password@host:port`).
const AUTHORITY_STOP: &[u8] = b"/?#\"'`<>\\";

/// Finds the password of URLs with a password in their user info (`https://user:pass@host`).
struct Url;

impl Detector for Url {
    fn kind(&self) -> Kind {
        Kind::of::<UrlPassword>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        urls(input, false, hits);
    }
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-'
}

/// Pushes the password of each URL whose scheme is (`db`) or is not a database's. The password runs
/// from the first `:` of the user info to the last `@` of the authority, so a password with an
/// unescaped `@` or `:` is still covered. A URL with a user and no password is no hit.
fn urls(input: &[u8], db: bool, hits: &mut Hits) {
    let mut at = 0;
    while !hits.overflowed() {
        let Some(offset) = input.get(at..).and_then(|rest| rest.windows(3).position(|w| w == b"://")) else { return };
        let sep = at.saturating_add(offset);
        let authority = sep.saturating_add(3);
        let end = skip(input, authority, |b| !b.is_ascii_whitespace() && !AUTHORITY_STOP.contains(&b));
        at = end.max(authority);
        let mut scheme_start = sep;
        while scheme_start > sep.saturating_sub(MAX_SCHEME) && before(input, scheme_start).is_some_and(is_scheme_byte) {
            scheme_start = scheme_start.saturating_sub(1);
        }
        let scheme = input.get(scheme_start..sep).unwrap_or_default().to_ascii_lowercase();
        if !scheme.first().is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let base = scheme.split(|&b| b == b'+').next().unwrap_or_default();
        if DB_SCHEMES.contains(&base) != db {
            continue;
        }
        let Some(userinfo) = input.get(authority..end).and_then(|a| a.iter().rposition(|&b| b == b'@')) else { continue };
        let Some(colon) = input.get(authority..authority.saturating_add(userinfo)).and_then(|u| u.iter().position(|&b| b == b':')) else {
            continue;
        };
        let password = authority.saturating_add(colon).saturating_add(1)..authority.saturating_add(userinfo);
        if let Some(range) = accept(input, password) {
            hits.push(range);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderKind {
    Authorization,
    ApiKey,
    Cookie,
}

/// A detector of one family of credential headers.
struct Header(HeaderKind);

impl Detector for Header {
    fn kind(&self) -> Kind {
        match self.0 {
            HeaderKind::Authorization => Kind::of::<AuthorizationHeader>(),
            HeaderKind::ApiKey => Kind::of::<ApiKeyHeader>(),
            HeaderKind::Cookie => Kind::of::<SessionCookie>(),
        }
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        headers(input, self.0, hits);
    }
}

/// Header names, lowercase, by family.
const HEADERS: &[(&[u8], HeaderKind)] = &[
    (b"api-key", HeaderKind::ApiKey),
    (b"authorization", HeaderKind::Authorization),
    (b"cookie", HeaderKind::Cookie),
    (b"ocp-apim-subscription-key", HeaderKind::ApiKey),
    (b"private-token", HeaderKind::ApiKey),
    (b"proxy-authorization", HeaderKind::Authorization),
    (b"set-cookie", HeaderKind::Cookie),
    (b"x-access-token", HeaderKind::ApiKey),
    (b"x-amz-security-token", HeaderKind::ApiKey),
    (b"x-api-key", HeaderKind::ApiKey),
    (b"x-api-token", HeaderKind::ApiKey),
    (b"x-auth-key", HeaderKind::ApiKey),
    (b"x-auth-token", HeaderKind::ApiKey),
    (b"x-goog-api-key", HeaderKind::ApiKey),
    (b"x-vault-token", HeaderKind::ApiKey),
];

/// `Authorization` schemes, lowercase; the credentials follow the scheme.
const AUTH_SCHEMES: &[&[u8]] = &[
    b"apikey",
    b"aws4-hmac-sha256",
    b"basic",
    b"bearer",
    b"digest",
    b"hoba",
    b"key",
    b"mutual",
    b"negotiate",
    b"ntlm",
    b"oauth",
    b"sharedkey",
    b"sso-key",
    b"token",
];

/// Pushes the credentials of each header of family `which`. A header value is the rest of its line
/// (headers do not span lines), up to a quote or a backslash so a header inside a quoted string
/// (`"Authorization: Bearer …\r\n"`) ends where the string's escape starts; a quoted value is the
/// inside of its quotes.
fn headers(input: &[u8], which: HeaderKind, hits: &mut Hits) {
    let mut at = 0;
    while at < input.len() && !hits.overflowed() {
        let Some(token) = next_token(input, at) else { return };
        let end = skip(input, token, is_key_byte);
        at = end;
        let start = after_escape(input, token, end);
        let name = input.get(start..end).unwrap_or_default();
        let Some(&(_, kind)) = HEADERS.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) else { continue };
        let mut p = end;
        let mut lead = before(input, start);
        if lead.is_some_and(|q| QUOTES.contains(&q) && get(input, end) == Some(q)) {
            p = p.saturating_add(1);
            lead = before(input, start.saturating_sub(1));
        }
        // Not part of a URL (`https://x-access-token:…@`) or of a longer name.
        if lead.is_some_and(|b| b"/:@=?&%".contains(&b)) || get(input, p) != Some(b':') {
            continue;
        }
        let v = skip_blank(input, p.saturating_add(1));
        // A cookie value may be quoted, so a cookie header runs on past a `"`.
        let stops: &[u8] = if kind == HeaderKind::Cookie { b"'`\\" } else { b"\"'`\\" };
        let (region, resume) = match get(input, v) {
            Some(q) if QUOTES.contains(&q) => {
                let quoted = quoted(input, v, Escape::Backslash, false);
                (trim_end(input, quoted.inner), quoted.end)
            }
            _ => {
                let end = skip(input, v, |b| !is_line_end(b) && !stops.contains(&b));
                (trim_end(input, v..end), end)
            }
        };
        at = at.max(resume);
        if kind != which {
            continue;
        }
        match kind {
            HeaderKind::Authorization => {
                if let Some(range) = credentials(input, region) {
                    hits.push(range);
                }
            }
            HeaderKind::ApiKey => {
                let blank = input.get(region.clone()).is_some_and(|r| r.iter().any(|&b| is_blank(b)));
                if !blank && let Some(range) = accept(input, region) {
                    hits.push(range);
                }
            }
            HeaderKind::Cookie => cookies(input, region, hits),
        }
    }
}

/// The credentials of an `Authorization` value: after a known scheme (`Bearer x` → `x`, the rest
/// of the value for schemes with parameters such as `Digest`), or the whole value when it is one
/// word. Two words or more with no known scheme first are prose: no hit.
fn credentials(input: &[u8], region: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(region.clone())?;
    let Some(space) = value.iter().position(|&b| is_blank(b)) else {
        // `Authorization: Bearer` alone names a scheme and holds no credentials.
        return if AUTH_SCHEMES.contains(&value.to_ascii_lowercase().as_slice()) { None } else { accept(input, region) };
    };
    let scheme = value.get(..space)?.to_ascii_lowercase();
    if !AUTH_SCHEMES.contains(&scheme.as_slice()) {
        return None;
    }
    accept(input, skip_blank(input, region.start.saturating_add(space))..region.end)
}

/// Cookie names that hold a session or a credential: with `sess` in them (`session`, `PHPSESSID`,
/// `_gh_sess`), or ending in `sid`, `token`, `auth` or `jwt`.
fn is_session_cookie(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.windows(4).any(|w| w == b"sess") || [b"sid".as_slice(), b"token", b"auth", b"jwt"].iter().any(|s| lower.ends_with(s))
}

/// Pushes the value of each session cookie in a `Cookie` or `Set-Cookie` value (`a=1; sid=…`).
fn cookies(input: &[u8], region: Range<usize>, hits: &mut Hits) {
    let mut at = region.start;
    while at < region.end && !hits.overflowed() {
        let part_end =
            input.get(at..region.end).and_then(|p| p.iter().position(|&b| b == b';')).map_or(region.end, |p| at.saturating_add(p));
        let part = skip_blank(input, at)..part_end;
        at = part_end.saturating_add(1);
        let Some(eq) = input.get(part.clone()).and_then(|p| p.iter().position(|&b| b == b'=')) else { continue };
        let name = trim_end(input, part.start..part.start.saturating_add(eq));
        if !input.get(name).is_some_and(is_session_cookie) {
            continue;
        }
        let v = skip_blank(input, part.start.saturating_add(eq).saturating_add(1));
        let value = if get(input, v) == Some(b'"') {
            let inner = v.saturating_add(1);
            inner..skip(input, inner, |b| b != b'"').min(part.end)
        } else {
            v..skip(input, v, |b| !b.is_ascii_whitespace() && b != b'"').min(part.end)
        };
        if let Some(range) = accept(input, value) {
            hits.push(range);
        }
    }
}

#[cfg(test)]
mod tests;

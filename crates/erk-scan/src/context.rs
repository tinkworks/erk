//! Detectors that find a secret by where it sits rather than by its shape: the value of a key with a
//! secret-like name (`password=…`, `"token": "…"`, `api_key: …`), the credentials of an
//! `Authorization` or API key header, a session cookie, the password in a URL or a database
//! connection string. Each hit covers the value only, so redaction keeps the key:
//! `password=[ERK:secret-assignment]`.
//!
//! Three engines do the parsing, and each detector runs one and keeps the hits of its own kind:
//!
//! - [`walk_assignments`] walks every word that could be a key, keeps those with a secret-like name
//!   ([`KeyInfo`]) and sorts each assignment into one [`Syntax`] by its punctuation and its place on
//!   the line: a quoted key (`json-secret`), a `password=` next to other connection string keys
//!   (`connection-string-password`), a key at the start of a line followed by `: ` (`yaml-secret`),
//!   a shell variable name at the start of a line followed by `=` (`env-secret`), anything else
//!   (`secret-assignment`). Each syntax reads its value its own way (quotes, escapes, line ends).
//!   The walk is the same for every syntax, so the five detectors that read assignments share one
//!   walk of each text ([`Walk`]).
//! - [`headers`] finds HTTP header names and reads the value after the colon.
//! - [`urls`] finds `scheme://user:password@host` and takes the password.
//!
//! When in doubt a value is redacted: a leaked secret is worse than an over-redacted value. False
//! positives are held down only by rules that cannot hide a real secret (all in `README.md`): the
//! key's last word must be a secret word (`password_hint`, `passwordless`, `token_count`,
//! `max_tokens` and `eos_token` are not secret keys); placeholders, references and empty values are
//! no hit, each only as the whole value and only in a form that holds no secret, provably or by a
//! strong convention ([`is_placeholder`]); an unquoted value made only of names, dots and brackets that is a call, an
//! index or a field of the key's own name is code, no hit ([`is_code`]), and so is the type of a field
//! or a parameter in a Rust declaration ([`rust_type::is_declared`]); an unquoted value after
//! `key:` with more words after it on the line is prose, no hit.
//!
//! Scanning is linear: every engine moves forward only, resumes after each value it read, and the
//! longest search (a quoted value that may span lines) ends at the next quote of its kind, which
//! the next quoted value starts with, or after [`MAX_QUOTED`] bytes.

use std::ops::Range;

use crate::anchors::{Anchors, Class, SECRET_HINTS};
use crate::detect::{Detector, Hits, shortest};
use crate::report::{Kind, KindName};

use command::SECRET_COMMANDS;
use rust_type::StructBodies;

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
/// same range the more specific kind names the finding. Where hits overlap but start at different
/// bytes, the scan merges them into their union, named by the hit that starts first.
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
/// It also bounds every line-based, template, URL and block value, so the streaming scanner's carry
/// covers every context hit and all the bytes one context decision reads.
pub(crate) const MAX_QUOTED: usize = 64 * 1024;
/// The longest URL scheme followed back from `://`.
const MAX_SCHEME: usize = 32;
/// The longest run of blanks or indentation read around a key or separator.
const MAX_BLANK: usize = 1024;

const QUOTES: &[u8] = b"\"'`";

fn get(input: &[u8], i: usize) -> Option<u8> {
    crate::work::add(1);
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
    crate::work::add(run);
    at.saturating_add(run)
}

/// Like [`skip`], but reads at most `max` bytes.
fn skip_bounded(input: &[u8], at: usize, max: usize, pred: impl Fn(u8) -> bool) -> usize {
    let limit = at.saturating_add(max).min(input.len());
    let run = input.get(at..limit).unwrap_or_default().iter().take_while(|&&b| pred(b)).count();
    crate::work::add(run);
    at.saturating_add(run)
}

fn skip_blank(input: &[u8], at: usize) -> usize {
    skip_bounded(input, at, MAX_BLANK, is_blank)
}

/// The position of the `\n` that ends the line holding `at`, or the input's end, reading at most
/// [`MAX_QUOTED`] bytes.
fn line_end(input: &[u8], at: usize) -> usize {
    let limit = at.saturating_add(MAX_QUOTED).min(input.len());
    let Some(rest) = input.get(at..limit) else { return at };
    let len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    crate::work::add(len);
    at.saturating_add(len)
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

/// The first word starting at or after `at` (a word that `at` is inside of is none) that holds a literal
/// of `class`, start and end: what [`next_token`] and [`skip`] come to once they skip the others.
fn next_hinted(input: &[u8], anchors: &Anchors, mut at: usize, class: Class) -> Option<(usize, usize)> {
    loop {
        // A hint is all key bytes, so it is inside one word.
        let hint = anchors.next(input, at, class)?;
        let mut start = hint;
        while start > at && before(input, start).is_some_and(is_key_byte) {
            start = start.saturating_sub(1);
        }
        let end = skip(input, hint, is_key_byte);
        if start > at || !before(input, start).is_some_and(is_key_byte) {
            return Some((start, end));
        }
        at = end;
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

/// How a value's bytes are read when deciding whether it is a placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interp {
    /// A `.env` value of an environment-style key (`DB_PASSWORD=`, `[A-Z_][A-Z0-9_]*`), unquoted or
    /// in double quotes: `$NAME` is a reference by convention. `#{x}` is literal there.
    Shell,
    /// A value read as written: a shell or `.env` value of any other key, which may be a
    /// `.properties` or INI line (`password=$HUNTER2X` holds `$HUNTER2X` in Java), a value in shell
    /// single quotes, a `.properties` or INI line. Neither `$NAME` nor `#{x}` is a placeholder.
    Verbatim,
    /// Anything else (JSON, YAML, a header, a generic `key=value`): `$NAME` is part of the value
    /// (`"$PASSWORD"` is a secret); `#{x}` is a template.
    Literal,
}

/// `range` if it holds a value worth redacting: not empty, no longer than [`MAX_QUOTED`] and not a
/// placeholder. A value that reaches the cap is not matched, like a token over `MAX_TOKEN` in the
/// entropy detector.
fn accept(input: &[u8], range: Range<usize>, interp: Interp) -> Option<Range<usize>> {
    let value = input.get(range.clone())?;
    (!value.is_empty() && value.len() < MAX_QUOTED && !is_placeholder(value, interp)).then_some(range)
}

/// Pushes a value unless it is only placeholders the scan could have written ([`Hits::only_placeholders`]).
fn push_value(input: &[u8], range: Range<usize>, hits: &mut Hits) {
    if !hits.only_placeholders(input, range.clone()) {
        hits.push(range);
    }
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
    b"string",
    b"token",
    b"true",
    b"undefined",
    b"~",
];

/// True for a whole value that is a placeholder, a reference to a secret kept elsewhere, or a mask,
/// not a secret. A value is skipped only when it holds no secret, provably or by a strong
/// convention (references and simple templates); anything else is redacted. Each form must be the
/// whole value, so a secret after it (`${X}hunter2`, `[ERK:x]hunter2`) is still a hit. `NAME` is an
/// environment variable name, `[A-Z_][A-Z0-9_]*`:
///
/// - one of [`PLACEHOLDER_WORDS`] (any case);
/// - `${NAME}`, `${NAME:-}` or `${NAME-}` anywhere, by convention (a default after `:-` may be a
///   secret, so it is a hit; so is `${db.password}` or `${Hunter2x}`);
/// - in `.env` values of an environment-style key only ([`Interp::Shell`]): `$NAME`, by convention.
///   `password=$HUNTER2X` may be a `.properties` line, which reads it literally; `$ecretP4ss` and
///   `$hunter` are no variable names; a command substitution (`$(…)`, a backtick command) may hold
///   the secret literally (`$(echo -n 'hunter2' | base64)`): all are hits, but for the next;
/// - one of [`SECRET_COMMANDS`], byte for byte: `$(gh auth token)`;
/// - a template in its simplest form ([`is_template`]), by convention: `{{ x }}`,
///   `{{- .Values.pw | b64enc -}}`, `<%= x %>`, `%(x)s`, `%s`, and `#{x}` except in shell and
///   `.env` values, which read it literally;
/// - a value in angle brackets with none inside (`<password>`), but not an ERB tag (`<% … %>`);
/// - `your_…`/`your-…`;
/// - one mask character repeated (`****`, `xxxx`, `....`).
fn is_placeholder(value: &[u8], interp: Interp) -> bool {
    let lower = value.to_ascii_lowercase();
    let first = lower.first().copied();
    let inner = lower.get(1..lower.len().saturating_sub(1)).unwrap_or_default();
    PLACEHOLDER_WORDS.contains(&lower.as_slice())
        || lower.is_empty()
        || SECRET_COMMANDS.contains(&value)
        || is_braced_reference(value)
        || (interp == Interp::Shell && value.strip_prefix(b"$").is_some_and(is_env_var))
        || (is_template(value) && !(interp != Interp::Literal && value.starts_with(b"#{")))
        || lower == b"%s"
        || (lower.len() >= 2
            && first == Some(b'<')
            && lower.last() == Some(&b'>')
            && !lower.starts_with(b"<%")
            && !inner.iter().any(|&b| b == b'<' || b == b'>'))
        || lower.starts_with(b"your_")
        || lower.starts_with(b"your-")
        || first.is_some_and(|f| b"*x.#".contains(&f) && lower.iter().all(|&b| b == f))
}

/// A name of a variable: a letter or `_`, then letters, digits and `_` (and `.` when `dots`).
fn is_name(name: &[u8], dots: bool) -> bool {
    name.first().is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || (dots && b == b'.'))
}

/// An environment variable name by convention: `[A-Z_][A-Z0-9_]*`. A `$` before anything else
/// (`$ecretP4ss`, `$hunter`) may be a literal value.
fn is_env_var(name: &[u8]) -> bool {
    name.first().is_some_and(|&b| b.is_ascii_uppercase() || b == b'_')
        && name.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// `${NAME}`, `${NAME:-}` or `${NAME-}` with an environment variable name: a reference with no
/// default that could be a secret.
fn is_braced_reference(value: &[u8]) -> bool {
    let Some(body) = value.strip_prefix(b"${").and_then(|r| r.strip_suffix(b"}")) else { return false };
    let name = body.strip_suffix(b":-").or_else(|| body.strip_suffix(b"-")).unwrap_or(body);
    is_env_var(name)
}

/// Template openers and their closers, the longest first. A template in a value is read through its
/// closer, blanks and all ([`template_at`]); only a simple one is a placeholder ([`is_template`]).
const TEMPLATES: &[(&[u8], &[u8])] = &[(b"{{{", b"}}}"), (b"{{", b"}}"), (b"{%", b"%}"), (b"<%", b"%>"), (b"#{", b"}")];

/// A template that is a placeholder when its body is a simple expression ([`is_simple_expression`]).
struct SimpleTemplate {
    open: &'static [u8],
    /// A marker the body may start with.
    lead: &'static [u8],
    close: &'static [u8],
    /// A marker the body may end with.
    trail: &'static [u8],
}

/// The markers are Jinja, Go and ERB whitespace control (`{{- x -}}`, `<%= x -%>`) and ERB's
/// unescaped output (`<%== x %>`). `{% … %}` is a statement and `<% … %>` runs code: neither is a
/// value, so neither is a placeholder.
const SIMPLE_TEMPLATES: &[SimpleTemplate] = &[
    SimpleTemplate { open: b"{{", lead: b"-", close: b"}}", trail: b"-" },
    SimpleTemplate { open: b"<%=", lead: b"=", close: b"%>", trail: b"-" },
    SimpleTemplate { open: b"#{", lead: b"", close: b"}", trail: b"" },
];

/// The longest template that is a placeholder; a longer one is redacted.
const MAX_TEMPLATE: usize = 256;

/// A whole value that is one template in its simplest form, at most [`MAX_TEMPLATE`] bytes: a
/// [`SIMPLE_TEMPLATES`] opener, a simple expression and its closer (`{{ vault_token }}`,
/// `{{- .Values.pw | b64enc -}}`, `<%= pw %>`, `#{pw}`), or `%(name)s`. A template with anything more
/// (a literal, quotes, a comma, `=`, parentheses: `{{ x | default('hunter2') }}`) may hold the
/// secret, so it is a hit.
fn is_template(value: &[u8]) -> bool {
    if value.len() > MAX_TEMPLATE {
        return false;
    }
    let simple = SIMPLE_TEMPLATES.iter().any(|&SimpleTemplate { open, lead, close, trail }| {
        value.strip_prefix(open).and_then(|r| r.strip_suffix(close)).is_some_and(|body| {
            let body = if lead.is_empty() { body } else { body.strip_prefix(lead).unwrap_or(body) };
            let body = if trail.is_empty() { body } else { body.strip_suffix(trail).unwrap_or(body) };
            is_simple_expression(body)
        })
    });
    let printf = value
        .strip_prefix(b"%(")
        .and_then(|r| r.split_last())
        .is_some_and(|(&conv, body)| conv.is_ascii_alphabetic() && body.strip_suffix(b")").is_some_and(|name| is_name(name, true)));
    simple || printf
}

/// The body of a simple template: a dotted path of names, Go's leading `.` allowed (`x`, `a.b`,
/// `.Values.pw`), then any number of `| filter` with no arguments, blanks around each part.
fn is_simple_expression(body: &[u8]) -> bool {
    let mut parts = body.split(|&b| b == b'|');
    let path = parts.next().unwrap_or_default().trim_ascii();
    let path = path.strip_prefix(b".").unwrap_or(path);
    let is_ident = |s: &[u8]| is_name(s, false);
    path.split(|&b| b == b'.').all(is_ident) && parts.all(|filter| is_ident(filter.trim_ascii()))
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// What a key word says about its value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KeyInfo {
    /// The key's last word is a secret word, so its value is a secret.
    secret: bool,
    /// The key is a secret one with an `s` after it (`tokens`, `api_keys`): only the strings of a list
    /// under it are read ([`is_listed_secret`]).
    plural: bool,
    /// The key's last word is `token` or ends in it: a short number under it is a count or a position
    /// ([`is_count`]).
    token: bool,
    /// The key is `password`, `passwd` or `pwd`: a password in a connection string.
    dsn_password: bool,
    /// The key's last part after a `.` or `-` (`password` in `spring.datasource.password`), as
    /// written: code that reads the value from a field of that name ends in it (`args.password`).
    field: Vec<u8>,
}

/// The whole keys that are a password in a connection string.
const DSN_PASSWORDS: &[&[u8]] = &[b"passwd", b"password", b"pwd"];
/// The last word that is secret after one of [`KEY_QUALIFIERS`].
const KEY_WORD: &str = "key";
/// Last words that are secret by themselves.
const SECRET_WORDS: &[&str] = &["passphrase", "passwd", "password", "secret", "token"];
/// Last words that are secret after another word only: `DB_PASS`, `MYSQL_PWD` (`PWD` alone is the
/// working directory).
const SECRET_AFTER_A_WORD: &[&str] = &["pass", "pwd"];
/// Words that make a following `key` a secret: `api_key`, `secretKey`, `PRIVATE-KEY`.
const KEY_QUALIFIERS: &[&str] =
    &["access", "account", "api", "app", "auth", "client", "encryption", "master", "private", "secret", "signing"];
/// One-word keys ending like a secret word: `PGPASSWORD`, `clientsecret`, `apikey`, `authtoken`.
const SECRET_SUFFIXES: &[&str] = &["accesskey", "apikey", "passphrase", "passwd", "password", "privatekey", "secret", "secretkey", "token"];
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
    SECRET_HINTS.iter().any(|n| key.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
}

/// The length of the shortest key whose value is a secret: one of the ways [`key_info`] reads one.
fn shortest_secret_key() -> usize {
    shortest(SECRET_WORDS)
        .min(shortest(SECRET_SUFFIXES))
        .min(shortest(SECRET_AFTER_A_WORD).saturating_add(1))
        .min(shortest(KEY_QUALIFIERS).saturating_add(KEY_WORD.len()))
}

/// What `key` says about its value, or `None` when it is no key worth reading.
fn key_info(key: &[u8]) -> Option<KeyInfo> {
    if key.len() > MAX_KEY || !mentions_secret(key) {
        return None;
    }
    singular_info(key).or_else(|| {
        let one = key.strip_suffix(b"s").or_else(|| key.strip_suffix(b"S"))?;
        singular_info(one).filter(|info| info.secret).map(|_| KeyInfo { plural: true, ..KeyInfo::default() })
    })
}

/// [`key_info`] of a key as it is, a plural not read as its singular.
fn singular_info(key: &[u8]) -> Option<KeyInfo> {
    let lower = key.to_ascii_lowercase();
    let dsn_password = DSN_PASSWORDS.contains(&lower.as_slice());
    // A number at the end counts the key, it does not name it: `password2`, `db_password_2`.
    let mut words = words(key);
    while words.last().is_some_and(|w| w.bytes().all(|b| b.is_ascii_digit())) {
        words.pop();
    }
    if let Some(last) = words.last_mut() {
        last.truncate(last.trim_end_matches(|c: char| c.is_ascii_digit()).len());
    }
    let last = words.last()?.as_str();
    let prev = words.len().checked_sub(2).and_then(|i| words.get(i)).map_or("", String::as_str);
    let secret = if SECRET_WORDS.contains(&last) {
        !(last == "token" && NOT_SECRET_TOKENS.contains(&prev))
    } else if SECRET_AFTER_A_WORD.contains(&last) {
        !prev.is_empty()
    } else if last == KEY_WORD {
        KEY_QUALIFIERS.contains(&prev)
    } else {
        SECRET_SUFFIXES.iter().any(|s| last.len() > s.len() && last.ends_with(s))
            && !NOT_SECRET_TOKENS.iter().any(|p| last.strip_suffix("token") == Some(p))
    };
    // Camel case splits a word written in mixed case (`PassWord` → `pass`, `word`). When the last
    // word decided nothing, the last run of letters and digits decides, in any case: `PassWord`,
    // `userPassWord`, `PassPhrase`. A last word that is itself a secret word (`maxToken`,
    // `nextPageToken`) was decided above.
    let decided = SECRET_WORDS.contains(&last) || SECRET_AFTER_A_WORD.contains(&last) || last == KEY_WORD;
    let named = lower.iter().rposition(u8::is_ascii_alphabetic).map_or(0, |p| p.saturating_add(1));
    let run = lower.get(..named).unwrap_or_default().rsplit(|b| !b.is_ascii_alphanumeric()).next().unwrap_or_default();
    let run = std::str::from_utf8(run).unwrap_or_default();
    let mixed = !decided
        && (SECRET_WORDS.contains(&run) || SECRET_SUFFIXES.iter().any(|s| run.ends_with(s)))
        && !NOT_SECRET_TOKENS.iter().any(|p| run.strip_suffix("token") == Some(p));
    let secret = secret || mixed;
    let field = key.rsplit(|&b| b == b'.' || b == b'-').next().unwrap_or_default().to_vec();
    let token = run.trim_end_matches(|c: char| c.is_ascii_digit()).ends_with("token");
    (secret || dsn_password).then_some(KeyInfo { secret, plural: false, token, dsn_password, field })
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
        if self.0 == Syntax::Json
            && let Some(range) = hits.field().and_then(|field| field.whole_value(input))
        {
            push_value(input, range, hits);
        }
    }

    /// The key, the least [`assignment`] reads between it and the value, and a value of one byte.
    fn shortest_text(&self) -> usize {
        let (key, between) = match self.0 {
            Syntax::Json => (shortest_secret_key(), b"\"\":".len()),
            Syntax::Yaml => (shortest_secret_key(), b": ".len()),
            Syntax::Env | Syntax::Generic => (shortest_secret_key(), b"=".len()),
            // The key that marks the line may be the value of the password: `pwd=uid=`.
            Syntax::Dsn => return shortest(DSN_PASSWORDS).saturating_add(shortest(DSN_KEYS)).saturating_add(b"==".len()),
        };
        key.saturating_add(between).saturating_add(1)
    }
}

/// One assignment of a secret-like key.
struct Found {
    syntax: Syntax,
    value: Option<Range<usize>>,
    /// The secrets of the list the value is, if it is one.
    list: Vec<Range<usize>>,
    resume: usize,
}

impl Found {
    fn one(syntax: Syntax, value: Option<Range<usize>>, resume: usize) -> Self {
        Self { syntax, value, list: Vec::new(), resume }
    }
}

/// Pushes the value of each assignment of syntax `want`, in input order. Stops only once a hit was
/// refused.
///
/// The walk is the same for every syntax, so the detectors of one pass share it: the first to ask
/// makes a [`Walk`] of the text, the others read it (#114).
fn assignments(input: &[u8], want: Syntax, hits: &mut Hits) {
    let need = hits.most_pushes();
    let pass = hits.pass();
    let local;
    let erk = |range: &Range<usize>| hits.only_placeholders(input, range.clone());
    let of = || pass.anchored(input, |anchors| Walk::of(input, anchors, need, erk));
    let walk = match pass.assignments.get_or_init(of) {
        shared if shared.serves(input, need) => shared,
        _ => {
            local = of();
            &local
        }
    };
    for value in walk.values(want) {
        if hits.overflowed() {
            return;
        }
        hits.push(value.clone());
    }
}

/// The value of every assignment of a secret-like key in one text, sorted by syntax, each in input
/// order: one walk of the words of the text ([`walk_assignments`]) for all five syntaxes.
#[derive(Debug)]
pub(crate) struct Walk {
    /// The text the walk read, by address and length. A pass holds its text borrowed and unchanged,
    /// so the same address and length are the same bytes.
    text: (usize, usize),
    /// The most values kept per syntax; the walk stops once every syntax has this many.
    most: usize,
    json: Vec<Range<usize>>,
    dsn: Vec<Range<usize>>,
    yaml: Vec<Range<usize>>,
    env: Vec<Range<usize>>,
    generic: Vec<Range<usize>>,
}

impl Walk {
    /// Walks `input`, keeping at most `most` values per syntax: a detector whose sink takes at most
    /// `most` pushes has overflowed by then, and stops. A value that is only placeholders the scan
    /// could have written (`erk`) holds no secret and is not kept.
    fn of(input: &[u8], anchors: &Anchors, most: usize, erk: impl Fn(&Range<usize>) -> bool) -> Self {
        let mut walk = Self {
            text: (input.as_ptr() as usize, input.len()),
            most,
            json: Vec::new(),
            dsn: Vec::new(),
            yaml: Vec::new(),
            env: Vec::new(),
            generic: Vec::new(),
        };
        walk_assignments(input, anchors, |syntax, value| {
            let most = walk.most;
            let values = walk.values_mut(syntax);
            if values.len() < most && !erk(&value) {
                values.push(value);
            }
            walk.is_full()
        });
        walk
    }

    /// True if this walk is of `input` and kept at least `need` values of each syntax that had
    /// that many.
    fn serves(&self, input: &[u8], need: usize) -> bool {
        self.text == (input.as_ptr() as usize, input.len()) && need <= self.most
    }

    fn values(&self, syntax: Syntax) -> &[Range<usize>] {
        match syntax {
            Syntax::Json => &self.json,
            Syntax::Dsn => &self.dsn,
            Syntax::Yaml => &self.yaml,
            Syntax::Env => &self.env,
            Syntax::Generic => &self.generic,
        }
    }

    fn values_mut(&mut self, syntax: Syntax) -> &mut Vec<Range<usize>> {
        match syntax {
            Syntax::Json => &mut self.json,
            Syntax::Dsn => &mut self.dsn,
            Syntax::Yaml => &mut self.yaml,
            Syntax::Env => &mut self.env,
            Syntax::Generic => &mut self.generic,
        }
    }

    fn is_full(&self) -> bool {
        [&self.json, &self.dsn, &self.yaml, &self.env, &self.generic].iter().all(|v| v.len() >= self.most)
    }
}

/// Calls `found` with the syntax and value of each assignment of a secret-like key, in input order,
/// until it returns true. Only words with one of [`SECRET_HINTS`] are read.
fn walk_assignments(input: &[u8], anchors: &Anchors, mut found: impl FnMut(Syntax, Range<usize>) -> bool) {
    let mut lines = Lines::default();
    let mut at = 0;
    while at < input.len() {
        let Some((token, end)) = next_hinted(input, anchors, at, Class::SECRET) else { return };
        at = end;
        let start = after_escape(input, token, end);
        let Some(key) = input.get(start..end).and_then(key_info) else { continue };
        if let Some(assigned) = assignment(input, start..end, &key, &mut lines) {
            at = at.max(assigned.resume);
            for value in assigned.value.into_iter().chain(assigned.list) {
                if found(assigned.syntax, value) {
                    return;
                }
            }
        }
    }
}

/// The key of the GitHub Actions permission to ask for an OIDC token, and what it may be set to
/// (`none` is one of [`PLACEHOLDER_WORDS`]).
const ID_TOKEN: &[u8] = b"id-token";
const ID_TOKEN_ACCESS: &[&[u8]] = &[b"read", b"write"];

/// Whether `value` is the access a workflow gives itself under `key` (`id-token: write`), not a token.
fn is_id_token_access(key: &[u8], value: &[u8]) -> bool {
    key == ID_TOKEN && ID_TOKEN_ACCESS.contains(&value)
}

/// Whether the key at `key` makes `value` something else than a secret: the access of
/// [`is_id_token_access`] after a `:`, or a type ([`rust_type::is_declared`]).
fn is_named_otherwise(input: &[u8], key: Range<usize>, syntax: Syntax, value: &Range<usize>, bodies: &mut StructBodies) -> bool {
    let bytes = |range: Range<usize>| input.get(range).unwrap_or_default();
    let access = is_id_token_access(bytes(key.clone()), bytes(value.clone())) && !bytes(key.end..value.start).contains(&b'=');
    access || (matches!(syntax, Syntax::Generic | Syntax::Yaml) && rust_type::is_declared(input, key, value, bodies))
}

/// What the walk remembers of the lines it has read, so that no line is read again for each key.
#[derive(Default)]
struct Lines {
    dsn: DsnLines,
    bodies: StructBodies,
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

/// The start of the blanks that end just before `at`, reading at most [`MAX_BLANK`] bytes.
fn blanks_before(input: &[u8], at: usize) -> usize {
    let mut start = at;
    let mut read = 0usize;
    while read < MAX_BLANK && before(input, start).is_some_and(is_blank) {
        start = start.saturating_sub(1);
        read = read.saturating_add(1);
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

/// The assignment whose key is at `key`, if there is one, with no value if [`is_named_otherwise`].
fn assignment(input: &[u8], key: Range<usize>, info: &KeyInfo, lines: &mut Lines) -> Option<Found> {
    let mut found = read_assignment(input, key.clone(), info, &mut lines.dsn)?;
    found.value = found.value.filter(|value| !is_named_otherwise(input, key, found.syntax, value, &mut lines.bodies));
    Some(found)
}

/// The assignment whose key is at `key`, if there is one, its value read by its syntax alone.
fn read_assignment(input: &[u8], key: Range<usize>, info: &KeyInfo, lines: &mut DsnLines) -> Option<Found> {
    let (start, end) = (key.start, key.end);
    if let Some(quote) = Quote::around(input, key) {
        // `"tokens": ["…"]`, `{"name": "DB_PASSWORD", "value": "…"}`: what follows `resume` is still
        // walked, so an assignment inside one of the strings is found as before.
        let list = list_after(input, end, quote)
            .filter(|_| info.secret || info.plural)
            .map(|open| list_strings(input, open, quote).into_iter().filter(|item| is_listed_secret(input, item, true)).collect());
        if let Some(list) = list {
            return Some(Found { syntax: Syntax::Json, value: None, list, resume: end });
        }
        if info.secret
            && let Some(value) = paired_value(input, start..end, quote)
        {
            let value = accept(input, value, Interp::Literal);
            return Some(Found::one(Syntax::Json, value, end));
        }
    }
    if before(input, start).is_some_and(|q| QUOTES.contains(&q) && get(input, end) == Some(q)) {
        // A quoted key: `"password": "…"`. (A quote before a key and none after it, as in
        // `"password=…"`, starts a string the assignment is inside of.)
        if !info.secret {
            return None;
        }
        let (sep, after) = separator(input, skip_blank(input, end.saturating_add(1)))?;
        let v = skip_bounded(input, after, MAX_BLANK, |b| b.is_ascii_whitespace());
        let (value, resume) = match get(input, v) {
            Some(q) if QUOTES.contains(&q) => quoted_value(input, v, Escape::Backslash, q == b'`', Interp::Literal),
            _ => quoted_key_unquoted_value(input, start.saturating_sub(1), sep, after, info),
        };
        return Some(Found::one(Syntax::Json, value, resume));
    }
    if start >= 2 && input.get(start.saturating_sub(2)..start) == Some(b"\\\"") && input.get(end..end.saturating_add(2)) == Some(b"\\\"") {
        // JSON inside a JSON string: `{\"password\":\"…\"}`.
        if !info.secret {
            return None;
        }
        let (_, after) = separator(input, skip_blank(input, end.saturating_add(2)))?;
        let v = skip_blank(input, after);
        if input.get(v..v.saturating_add(2)) != Some(b"\\\"") {
            // Only a number: an escaped quote around the name does not make sure the rest is JSON.
            let number = number_at(input, v).filter(|number| !(info.token && input.get(number.clone()).is_some_and(is_count)));
            return Some(Found::one(Syntax::Json, number, after));
        }
        let (value, resume) = escaped_quoted_value(input, v.saturating_add(2));
        return Some(Found::one(Syntax::Json, value, resume));
    }
    let lead = lead(input, start);
    if let Lead::LineStart { column } | Lead::ListItem { column } = lead
        && get(input, end) == Some(b':')
        && get(input, end.saturating_add(1)).is_none_or(|b| is_blank(b) || is_line_end(b))
    {
        if !info.secret {
            return None;
        }
        // A dotted key (`spring.datasource.password: …`) is a `.properties` line as often as YAML.
        let dotted = input.get(start..end).is_some_and(|k| k.contains(&b'.'));
        let (value, resume) = yaml_value(input, end.saturating_add(1), column, dotted);
        return Some(Found::one(Syntax::Yaml, value, resume));
    }
    let p = skip_blank(input, end);
    let (sep, after) = separator(input, p)?;
    // Blanks after the separator are skipped, `=` included: `.properties`, INI and libpq trim them
    // (`password= hunter2` holds `hunter2`).
    let v = skip_blank(input, after);
    if sep == Sep::Equals && info.dsn_password && lines.is_dsn(input, start) {
        let (value, resume) = dsn_value(input, v);
        return Some(Found::one(Syntax::Dsn, value, resume));
    }
    if !info.secret {
        return None;
    }
    let plain_equals = p == end && get(input, p) == Some(b'=') && after == p.saturating_add(1);
    if plain_equals && matches!(lead, Lead::LineStart { .. } | Lead::Export) && input.get(start..end).is_some_and(is_env_name) {
        let dotenv = input.get(start..end).is_some_and(is_env_var);
        let (value, resume) = env_value(input, after, dotenv);
        return Some(Found::one(Syntax::Env, value, resume));
    }
    // Any other key at the start of a line before a bare `=` is a `.properties` or INI line
    // (`spring.datasource.password=…`, `password = …`). A flag (`--password=…`) is none.
    let bare_equals = get(input, p) == Some(b'=') && after == p.saturating_add(1);
    if bare_equals && matches!(lead, Lead::LineStart { .. }) && get(input, start) != Some(b'-') {
        let (value, resume) = properties_value(input, v, &info.field);
        return Some(Found::one(Syntax::Generic, value, resume));
    }
    // `key:value` with nothing between is a URL, a URN or a `user:password` pair, not this, unless it
    // is a whole line that looks like a password.
    if sep == Sep::Colon && !get(input, after).is_some_and(|b| is_blank(b) || QUOTES.contains(&b)) {
        let alone = p == end && matches!(lead, Lead::LineStart { .. } | Lead::ListItem { .. });
        // Read here, not by `generic_value`: that ends a value at `&`, which a password may hold.
        let end = if alone { bare_password_end(input, after)? } else { return None };
        let value = if is_code(input, after..end, &info.field) { None } else { accept(input, after..end, Interp::Literal) };
        return Some(Found::one(Syntax::Generic, value, end));
    }
    let (value, resume) = generic_value(input, v, sep, &info.field);
    Some(Found::one(Syntax::Generic, value, resume))
}

/// The end of the word at `at` when it is the rest of the line but for blanks, and has 8 to 128 bytes
/// with a letter and a digit, and none of `:`, `/`, a quote, a bracket or a separator:
/// `token:hunter2x`, but not `tokens:write`, `secret:arn:…` or `token:u32,`.
fn bare_password_end(input: &[u8], at: usize) -> Option<usize> {
    let end = skip_bounded(input, at, 129, |b| b.is_ascii_alphanumeric() || b"_-.+=!@#$%^&*~".contains(&b));
    let word = input.get(at..end).unwrap_or_default();
    let password = (8..=128).contains(&word.len())
        && word.iter().any(u8::is_ascii_alphabetic)
        && word.iter().any(u8::is_ascii_digit)
        && get(input, skip_blank(input, end)).is_none_or(is_line_end);
    password.then_some(end)
}

/// An unquoted value after a quoted key whose opening quote is at `quote`. At the start of a line
/// after `: ` (YAML, or pretty-printed JSON) it is a block scalar or the rest of the line before a
/// ` #` comment and a trailing `,`; elsewhere (`{"password": x}`) it is read as a generic value.
/// Objects and aliases are no hit, lists are read by [`list_strings`]; numbers are, but for a count under
/// a `token` key ([`is_count`]). A template is read before the test for an
/// object, so `"password": {{ x | default("hunter2") }}` is a hit ([`template_at`]).
fn quoted_key_unquoted_value(input: &[u8], quote: usize, sep: Sep, after: usize, info: &KeyInfo) -> Value {
    let v = skip_blank(input, after);
    let column = match lead(input, quote) {
        Lead::LineStart { column } | Lead::ListItem { column } => Some(column),
        Lead::Export | Lead::Other => None,
    };
    let line_start = column.is_some();
    match get(input, v) {
        None | Some(b'\r' | b'\n') => return (None, v),
        _ if starts_template(input, v) => {}
        Some(b'{' | b'[' | b'*') => return (None, v),
        Some(b'|' | b'>') if line_start => {
            if let Some(found) = block_scalar(input, v, column.unwrap_or_default()) {
                return found;
            }
        }
        _ => {}
    }
    if line_start && sep == Sep::Colon {
        let comment = line_value_end(input, v, true, false);
        let end = line_end(input, comment);
        if comment.saturating_sub(v) >= MAX_QUOTED {
            return (None, end);
        }
        let mut range = trim_end(input, v..comment);
        if range.end > range.start && before(input, range.end) == Some(b',') {
            range = trim_end(input, range.start..range.end.saturating_sub(1));
        }
        let code = is_code(input, range.clone(), &info.field) || (info.token && input.get(range.clone()).is_some_and(is_count));
        return (if code { None } else { accept(input, range, Interp::Literal) }, end);
    }
    let end = generic_end(input, v);
    let code = is_code(input, v..end, &info.field) || (info.token && input.get(v..end).is_some_and(is_count));
    (if code { None } else { accept(input, v..end, Interp::Literal) }, end)
}

/// How a quoted value escapes its quote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Escape {
    /// `\"`, `\\`: JSON, YAML double quotes, shell double quotes, most languages.
    Backslash,
    /// `''`: YAML single quotes.
    Doubling,
    /// Either: connection strings (libpq `\'`, ADO.NET `""`).
    Both,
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
    let doubling = matches!(escape, Escape::Doubling | Escape::Both);
    let backslash = matches!(escape, Escape::Backslash | Escape::Both);
    let mut at = first;
    while at < limit {
        match get(input, at) {
            Some(b) if b == quote => {
                if doubling && get(input, at.saturating_add(1)) == Some(quote) {
                    at = at.saturating_add(2);
                    continue;
                }
                return Quoted { inner: first..at, end: at.saturating_add(1), closed: true };
            }
            Some(b'\\') if backslash => at = at.saturating_add(2),
            Some(b'\n') if !multiline => break,
            _ => at = at.saturating_add(1),
        }
    }
    Quoted { inner: first..at.min(input.len()), end: at.min(input.len()), closed: false }
}

/// A quoted value as a hit: the inside of the quotes. With no closing quote (the text was cut off)
/// it is the rest of the line after the opening quote, or, for a value that may span lines, the
/// rest of the input.
fn quoted_value(input: &[u8], open: usize, escape: Escape, multiline: bool, interp: Interp) -> Value {
    let q = quoted(input, open, escape, multiline);
    if q.closed {
        return (accept(input, q.inner, interp), q.end);
    }
    let first = open.saturating_add(1);
    if q.inner.end.saturating_sub(first) >= MAX_QUOTED {
        return (None, q.inner.end);
    }
    let end = if multiline { q.inner.end } else { line_end(input, first) };
    (accept(input, trim_end(input, first..end), interp), end)
}

/// A string inside a JSON string, from `first` (after its escaped opening quote) to the next `\\"`
/// that no inner backslash (`\\\\`) escapes. One line; with no closing `\\"` (a log line cut off)
/// it is the rest of the line.
fn escaped_quoted_value(input: &[u8], first: usize) -> Value {
    let q = escaped_quoted(input, first);
    if q.closed {
        return (accept(input, q.inner, Interp::Literal), q.end);
    }
    if q.inner.len() >= MAX_QUOTED {
        return (None, q.end);
    }
    (accept(input, trim_end(input, q.inner), Interp::Literal), q.end)
}

/// The string [`escaped_quoted_value`] reads; one with no closing `\\"` ends at its line end.
fn escaped_quoted(input: &[u8], first: usize) -> Quoted {
    let mut at = first;
    let limit = first.saturating_add(MAX_QUOTED).min(input.len());
    while at < limit {
        let Some(b) = get(input, at) else { break };
        match (b, get(input, at.saturating_add(1))) {
            (b'\\', Some(b'"')) => return Quoted { inner: first..at, end: at.saturating_add(2), closed: true },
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
    let end = at.min(limit);
    Quoted { inner: first..end, end, closed: false }
}

/// A shell or `.env` value after `=` at `after`, of a key that is `dotenv` (`[A-Z_][A-Z0-9_]*`) or
/// not. Blanks after the `=` are skipped (dotenv trims them); then double quotes (backslash
/// escapes), single quotes (no escapes), both may span lines; or an unquoted value that runs to the
/// line end ([`line_value_end`]); `\` at a line end continues it on the next line. `#`, `;`, `&`,
/// `|`, `<`, `>` and blanks inside are part of it: dotenv reads them literally, and where the line is
/// a shell command (`PGPASSWORD=x psql`) redacting the rest of it hides only the command.
///
/// Only a `dotenv` key's value is read as dotenv: a blank followed by `#` after the value starts a
/// comment, and `$NAME` and `${NAME}` are references ([`Interp::Shell`]), no hit. Any other key
/// (`password=`, `db_password=`) may be a `.properties` or INI line, which has no trailing comments
/// and reads `$` literally: its value runs to the line end, `$NAME` is a hit, and a quoted value
/// with more after its closing quote runs to the line end too ([`quoted_line_value`]). A comment
/// never starts the value: python-dotenv and Java both read `KEY= #x` as `#x`. `$(…)` and backticks
/// may hold the secret, so they are hits, but for [`SECRET_COMMANDS`] as the whole value or before a
/// command of plain words ([`command::before_plain_words`]). What the shell joins to the closing quote
/// of a `dotenv` key's value (`"${X}"hunter2x`) makes the whole word the value.
fn env_value(input: &[u8], after: usize, dotenv: bool) -> Value {
    let v = skip_blank(input, after);
    let interp = if dotenv { Interp::Shell } else { Interp::Verbatim };
    if dotenv && let Some(end) = command::before_plain_words(input, v) {
        // The walk goes on in the command, so an assignment there is read as any other.
        return (None, end);
    }
    match get(input, v) {
        Some(b'"') if dotenv => shell_quoted_value(input, v, Escape::Backslash, interp),
        Some(b'\'') if dotenv => shell_quoted_value(input, v, Escape::None, Interp::Verbatim),
        Some(b'"') => quoted_line_value(input, v, Escape::Backslash, true, interp),
        Some(b'\'') => quoted_line_value(input, v, Escape::None, true, interp),
        _ => {
            let end = line_value_end(input, v, dotenv, true);
            if end.saturating_sub(v) >= MAX_QUOTED {
                return (None, end);
            }
            (accept(input, trim_end(input, v..end), interp), end)
        }
    }
}

/// A quoted shell value ([`quoted_value`], which may span lines), or the whole word when more is joined
/// to a value of one line ([`command::joined`]).
fn shell_quoted_value(input: &[u8], open: usize, escape: Escape, interp: Interp) -> Value {
    let q = quoted(input, open, escape, true);
    if q.closed
        && !input.get(q.inner).unwrap_or_default().contains(&b'\n')
        && let Some(end) = command::joined(input, open, q.end)
    {
        // The walk goes on after the quote: what is joined may hold an assignment itself.
        return (accept(input, open..end, Interp::Verbatim), q.end);
    }
    quoted_value(input, open, escape, true, interp)
}

/// The end of an unquoted value at `v` that runs to its line end. Templates in it are read through
/// their closers, blanks and `#` included, and a statement or an unclosed template runs to the line
/// end ([`template_at`]). With `continuation`, a `\` at a line end continues the value on the next
/// line, that of a statement or an unclosed template too ([`continues`]). With `comments` (dotenv, YAML), a blank followed by `#` after the value ends it; a `#`
/// first, after blanks or not, is part of the value. A lone `\r` does not end the line.
fn line_value_end(input: &[u8], v: usize, comments: bool, continuation: bool) -> usize {
    let mut at = v;
    let limit = v.saturating_add(MAX_QUOTED).min(input.len());
    loop {
        if at >= limit {
            return limit;
        }
        match template_at(input, at) {
            Some(TemplateEnd::Closed(end)) => {
                at = end.min(limit);
                continue;
            }
            Some(TemplateEnd::Line(end)) if continuation && continues(input, end) => {
                at = end.saturating_add(1).min(limit);
                continue;
            }
            Some(TemplateEnd::Line(end)) => return end.min(limit),
            None => {}
        }
        let Some(b) = get(input, at) else { break };
        match b {
            b'\\' if continuation => {
                let crlf = get(input, at.saturating_add(1)) == Some(b'\r') && get(input, at.saturating_add(2)) == Some(b'\n');
                at = at.saturating_add(if crlf { 3 } else { 2 }).min(limit);
            }
            b'\n' => break,
            b' ' | b'\t' if comments && at > v => {
                let next = skip_blank(input, at);
                if get(input, next) == Some(b'#') {
                    break;
                }
                at = next.min(limit);
            }
            _ => at = at.saturating_add(1),
        }
    }
    at.min(limit)
}

/// Whether the line that ends at the `\n` at `end` is continued on the next: it ends in an odd
/// number of `\` (before a `\r`, if any), as Java's `Properties.load` reads it. The run counted is
/// part of a line the caller has just read, so no byte is read more than twice.
fn continues(input: &[u8], end: usize) -> bool {
    if get(input, end) != Some(b'\n') {
        return false;
    }
    let from = end.saturating_sub(MAX_QUOTED);
    let line = input.get(from..end).unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
}

/// A quoted value on a line that may hold more after its closing quote, where quotes may be
/// literal: a `.properties` or INI line reads `password="abc" #x` as all of `"abc" #x`. When only
/// blanks, `;` or `,` follow the closing quote on its line, the value is the inside of the quotes,
/// read with `interp`; otherwise it is everything from the opening quote to that line end, read
/// verbatim and continued after a `\` at it, templates read whole ([`line_value_end`]): Java reads
/// `password="abc" \` and a next line `  hunter2` as `"abc" hunter2`. A cut-off value is read as by
/// [`quoted_value`].
fn quoted_line_value(input: &[u8], open: usize, escape: Escape, multiline: bool, interp: Interp) -> Value {
    let q = quoted(input, open, escape, multiline);
    if !q.closed {
        return quoted_value(input, open, escape, multiline, interp);
    }
    // Only a continued line needs the slower read: without a `\` at its end, both end there.
    let limit = open.saturating_add(MAX_QUOTED).min(input.len());
    let mut end = line_end(input, q.end).min(limit);
    if continues(input, end) {
        end = line_value_end(input, q.end, false, true).min(limit);
    }
    let rest = input.get(q.end..end).unwrap_or_default();
    if rest.iter().all(|&b| is_blank(b) || b"\r;,".contains(&b)) {
        return (accept(input, q.inner, interp), q.end);
    }
    if end.saturating_sub(open) >= MAX_QUOTED {
        return (None, end);
    }
    (accept(input, trim_end(input, open..end), Interp::Verbatim), end)
}

/// The value of a `.properties` or INI line (`spring.datasource.password=…`, `password = …` at the
/// start of a line). Java and Python's configparser have no trailing comments and read the rest of
/// the line, `#`, blanks and all, so the value runs to the line end, continued after a `\` at it
/// ([`line_value_end`]), and is read verbatim. A quoted value is read as in code, unless more follows
/// its closing quote ([`quoted_line_value`]). The line may be code: a value that is code
/// ([`is_code`]) is no hit when nothing but blanks and `;` follow it on its line, after its string
/// argument and closer if it has one (`os.environ["X"]`; not `os.environ["X"] + "hunter2"`). A
/// value that ends in `;` after a placeholder (`null;`, `false ;`, `password;`) is a statement too,
/// no hit; any other value before a `;` (`hunter2;`, `accessToken;`, `1234;`) is a hit, `;` and all.
fn properties_value(input: &[u8], v: usize, field: &[u8]) -> Value {
    match get(input, v) {
        Some(q) if QUOTES.contains(&q) => quoted_line_value(input, v, Escape::Backslash, q == b'`', Interp::Literal),
        _ => {
            let end = line_value_end(input, v, false, true);
            if end.saturating_sub(v) >= MAX_QUOTED {
                return (None, end);
            }
            let run = generic_end(input, v);
            let range = trim_end(input, v..end);
            let code_end = if get(input, run).is_some_and(|q| QUOTES.contains(&q)) {
                // The string argument and the closer of a call or an index.
                let arg = quoted(input, run, Escape::Backslash, false);
                (arg.closed && get(input, arg.end).is_some_and(|b| b == b')' || b == b']')).then(|| arg.end.saturating_add(1))
            } else {
                Some(run)
            };
            let trivial = |from: usize| input.get(from..range.end).is_some_and(|r| r.iter().all(|&b| is_blank(b) || b == b';'));
            if let Some(code_end) = code_end
                && run > v
                && code_end <= range.end
                && trivial(code_end)
                && is_code(input, v..run, field)
            {
                return (None, code_end);
            }
            // A statement (`this.token = null;`): the value before its `;` may be a placeholder.
            let mut stmt_end = range.end;
            while stmt_end > v && before(input, stmt_end).is_some_and(|b| is_blank(b) || b == b';') {
                stmt_end = stmt_end.saturating_sub(1);
            }
            if stmt_end < range.end && accept(input, v..stmt_end, Interp::Verbatim).is_none() {
                return (None, end);
            }
            (accept(input, range, Interp::Verbatim), end)
        }
    }
}

/// A YAML value after `key:`. Block scalars (`|`, `>`) span the following lines indented more than
/// the key; quoted scalars may span lines; a plain scalar is the rest of the line before a ` #`
/// comment and is no hit if it has a blank inside (prose looks like that, secrets do not). A `#`
/// first is part of the value, not a comment: the line may be a `.properties` `key: value`, which
/// reads `password: #x` as `#x`. A template (`{{ … }}`, `{% … %}`, `<% … %>`, a Helm `Secret`'s
/// usual form) is read first, through its closer, to the line end before a ` #` comment, blanks
/// and all ([`line_value_end`]); a statement runs to the line end. Aliases (`*x`) and flow
/// collections (`{`, `[`) are no hit. A tag or anchor (`!x`, `&x`, up to two) is skipped when a
/// value follows it on its line. One that ends its line is the value (#110), as a `key: value` line
/// in a config that is not YAML may well hold `password: &hunter2`, unless [`names_a_node`] says it
/// tags or anchors the block node below or is a type in code. A token with text after it on its
/// line (`&mut x`, `&'a str,`) is skipped as on main, and what follows is the value. One over
/// [`MAX_KEY`] bytes is the value, with the rest of its line.
///
/// A `dotted` key (`spring.datasource.password: …`) is read as a `.properties` line: after any
/// block scalar, the value runs to the line end, `#` and blanks included, continued after a `\` at
/// it, and a quoted one with more after its closing quote does too ([`quoted_line_value`]).
fn yaml_value(input: &[u8], after: usize, column: usize, dotted: bool) -> Value {
    let mut v = skip_blank(input, after);
    for _ in 0..2 {
        if !matches!(get(input, v), Some(b'!' | b'&')) {
            break;
        }
        let end = skip_bounded(input, v, MAX_KEY, |b| !b.is_ascii_whitespace());
        if get(input, end).is_some_and(|b| !b.is_ascii_whitespace()) {
            // Longer than any tag or anchor read: a value, read with the rest of its line.
            return yaml_plain(input, v, true);
        }
        let token = input.get(v..end).unwrap_or_default();
        let next = skip_blank(input, end);
        if matches!(get(input, next), None | Some(b'\r' | b'\n' | b'#')) {
            // Nothing after it on its line but a comment: it is the value, unless it names the
            // block node below it, is a tag, or is a type in code.
            if names_a_node(input, token, end, column) {
                return (None, end);
            }
            break;
        }
        v = next;
    }
    match get(input, v) {
        None | Some(b'\r' | b'\n') => (None, v),
        Some(b'|' | b'>') => block_scalar(input, v, column).unwrap_or_else(|| yaml_plain(input, v, dotted)),
        Some(b'"') if dotted => quoted_line_value(input, v, Escape::Backslash, true, Interp::Literal),
        Some(b'\'') if dotted => quoted_line_value(input, v, Escape::Doubling, true, Interp::Literal),
        Some(b'"') => quoted_value(input, v, Escape::Backslash, true, Interp::Literal),
        Some(b'\'') => quoted_value(input, v, Escape::Doubling, true, Interp::Literal),
        _ if dotted || starts_template(input, v) => yaml_plain(input, v, dotted),
        Some(b'*' | b'{' | b'[') => (None, v.saturating_add(1)),
        Some(_) => yaml_plain(input, v, false),
    }
}

/// The Rust types that follow a `&` in a signature.
const PRIMITIVES: &[&[u8]] = &[
    b"bool", b"char", b"f32", b"f64", b"i128", b"i16", b"i32", b"i64", b"i8", b"isize", b"self", b"Self", b"str", b"u128", b"u16", b"u32",
    b"u64", b"u8", b"usize",
];

/// Whether a tag or anchor `token` that ends its line (before a comment) is no value: a tag that is
/// a word (`!Ref`, `!aws/secret`) or has the `!!` handle (`!!binary`); a Rust type (`&str,`,
/// `&[u8]`, `&Secret` before a `)`); or the anchor or tag of the block node on the lines below
/// it, indented deeper than `column` or a `- ` item at it. A password has a digit or a symbol, and
/// a line of a config that is not YAML is followed by its sibling, so `password: &hunter2xyz`
/// stays the value (#110).
fn names_a_node(input: &[u8], token: &[u8], end: usize, column: usize) -> bool {
    if let Some(tag) = token.strip_prefix(b"!") {
        let word = |b: u8| b.is_ascii_alphabetic() || matches!(b, b'/' | b':' | b'.' | b'-' | b'_');
        if tag.starts_with(b"!") || tag.iter().all(|&b| word(b)) {
            return true;
        }
    } else if let Some(body) = token.strip_prefix(b"&") {
        let code_end = token.last().is_some_and(|&b| matches!(b, b',' | b')' | b';' | b'{' | b'>'));
        if code_end || body.starts_with(b"[") || body.contains(&b'<') || body.windows(2).any(|w| w == b"::") || PRIMITIVES.contains(&body) {
            return true;
        }
    }
    let limit = end.saturating_add(MAX_QUOTED).min(input.len());
    let mut line = line_end(input, end).saturating_add(1);
    for _ in 0..64 {
        if line >= limit {
            return false;
        }
        let content = skip(input, line, |b| b == b' ');
        let stop = line_end(input, line).min(limit);
        let text = trim_end(input, content..stop);
        let first = get(input, content);
        if !text.is_empty() && first != Some(b'#') {
            let indent = content.saturating_sub(line);
            let item = first == Some(b'-') && get(input, content.saturating_add(1)).is_none_or(|b| is_blank(b) || is_line_end(b));
            return indent > column || (indent == column && item) || matches!(first, Some(b')' | b'}' | b']'));
        }
        line = stop.saturating_add(1);
    }
    false
}

/// A plain scalar at `v`, or a value that starts with a template, or any value of a `dotted` key.
/// Only a plain scalar with no template in front is prose when it has a blank inside.
fn yaml_plain(input: &[u8], v: usize, dotted: bool) -> Value {
    let stop = line_value_end(input, v, !dotted, dotted);
    let end = line_end(input, stop);
    if stop.saturating_sub(v) >= MAX_QUOTED {
        return (None, end);
    }
    let range = trim_end(input, v..stop);
    let prose = !dotted && !starts_template(input, v) && input.get(range.clone()).is_some_and(|value| value.iter().any(|&b| is_blank(b)));
    let interp = if dotted { Interp::Verbatim } else { Interp::Literal };
    (if prose { None } else { accept(input, range, interp) }, end)
}

/// A block scalar whose `|` or `>` is at `v`: the lines after it that are blank or indented more
/// than `column`, from the first content byte to the end of the last line with content. `None` if
/// `v` starts no block scalar header.
fn block_scalar(input: &[u8], v: usize, column: usize) -> Option<Value> {
    let cap = v.saturating_add(MAX_QUOTED);
    let limit = cap.min(input.len());
    let mut h = skip_bounded(input, v.saturating_add(1), 64, |b| b == b'+' || b == b'-' || b.is_ascii_digit());
    h = skip_blank(input, h);
    if get(input, h) == Some(b'#') {
        h = line_end(input, h).min(limit);
    }
    if !get(input, h).is_none_or(is_line_end) {
        return None;
    }
    let header_end = line_end(input, h).min(limit);
    let mut line = header_end.saturating_add(1).min(limit);
    let (mut first, mut last) = (None, header_end);
    let mut truncated = false;
    while line < limit {
        let content = skip(input, line, |b| b == b' ');
        let end = line_end(input, line).min(limit);
        let text = trim_end(input, content..end);
        if !text.is_empty() {
            if content.saturating_sub(line) <= column {
                break;
            }
            first.get_or_insert(content);
            last = text.end;
        }
        if end >= limit {
            if limit == cap {
                truncated = true;
            }
            break;
        }
        line = end.saturating_add(1);
    }
    if truncated {
        return Some((None, header_end));
    }
    Some(match first {
        Some(first) => (accept(input, trim_end(input, first..last), Interp::Literal), last),
        None => (None, header_end),
    })
}

/// A connection string value at `v`: in quotes (libpq `'…'` with `\'` and `\\`; ADO.NET `"…"` or
/// `'…'` with the quote doubled), in ODBC braces (`{…}`, `}}` for a `}`), or a run up to a blank,
/// `;` or quote in which a backslash escapes the next byte (libpq). A `\"` or `\n` ends the run: it is
/// the escape of a string the connection string is inside of. Quotes and braces do not span lines;
/// one not closed on its line is redacted to the line end.
fn dsn_value(input: &[u8], v: usize) -> Value {
    match get(input, v) {
        Some(b'\'' | b'"') => quoted_value(input, v, Escape::Both, false, Interp::Literal),
        Some(b'{') => braced_value(input, v),
        _ => {
            let mut at = v;
            while let Some(b) = get(input, at) {
                match b {
                    b'\\' => match get(input, at.saturating_add(1)) {
                        None | Some(b'"' | b'n' | b'r' | b't' | b'\r' | b'\n') => break,
                        Some(_) => at = at.saturating_add(2),
                    },
                    _ if b.is_ascii_whitespace() || b";\"'`".contains(&b) => break,
                    _ => at = at.saturating_add(1),
                }
            }
            let end = at.min(input.len());
            (accept(input, v..end, Interp::Literal), end)
        }
    }
}

/// An ODBC value in braces whose `{` is at `open`: up to a `}` that is not doubled.
fn braced_value(input: &[u8], open: usize) -> Value {
    let first = open.saturating_add(1);
    let mut at = first;
    while let Some(b) = get(input, at) {
        match b {
            b'}' if get(input, at.saturating_add(1)) == Some(b'}') => at = at.saturating_add(2),
            b'}' => return (accept(input, first..at, Interp::Literal), at.saturating_add(1)),
            b'\n' => break,
            _ => at = at.saturating_add(1),
        }
    }
    let end = at.min(input.len());
    (accept(input, trim_end(input, first..end), Interp::Literal), end)
}

/// Bytes that end an unquoted value in a generic assignment: list and statement separators, a query
/// string's `&`, and quotes. Brackets are read by [`generic_end`].
const GENERIC_STOP: &[u8] = b",;&\"'`";

/// Where a template that starts in a value ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TemplateEnd {
    /// Just after its closer: the value may go on.
    Closed(usize),
    /// At the end of its line (the `\n` or the input's end), and so does the value.
    Line(usize),
}

/// Whether a template opener ([`TEMPLATES`]) is at `at`.
fn starts_template(input: &[u8], at: usize) -> bool {
    input.get(at..).is_some_and(|rest| TEMPLATES.iter().any(|(open, _)| rest.starts_with(open)))
}

/// The template that starts at `at`, if one does ([`TEMPLATES`]). An output template (`{{ … }}`,
/// `<%= … %>`, `#{…}`) is read through its closer, blanks and all, however long; one with no closer
/// on its line runs to the line end. A statement (`{% … %}`, or `<% … %>` without `=`) may wrap a
/// literal in a condition (`{% if prod %}hunter2{% else %}…{% endif %}`), so it runs to the line
/// end. The closer search stops at the line end, and the value ends no earlier, so no byte is read
/// again for the next value.
fn template_at(input: &[u8], at: usize) -> Option<TemplateEnd> {
    let rest = input.get(at..)?;
    let &(open, close) = TEMPLATES.iter().find(|(open, _)| rest.starts_with(open))?;
    let statement = open == b"{%" || (open == b"<%" && get(input, at.saturating_add(2)) != Some(b'='));
    let cap = at.saturating_add(MAX_QUOTED).min(input.len());
    let mut p = at.saturating_add(open.len());
    if !statement {
        while p < cap {
            match get(input, p) {
                None | Some(b'\n') => break,
                Some(_) if input.get(p..).is_some_and(|r| r.starts_with(close)) => {
                    return Some(TemplateEnd::Closed(p.saturating_add(close.len()).min(cap)));
                }
                Some(_) => p = p.saturating_add(1),
            }
        }
    }
    Some(TemplateEnd::Line(line_end(input, p.min(input.len())).min(cap)))
}

/// The end of an unquoted generic value at `v`: the first blank, line end or [`GENERIC_STOP`] byte.
/// Brackets opened inside the value are part of it with their closers (`hunter(2)`, `p@ss[w0rd]`); a
/// closer with none open ends the value when the value could end after it (a blank, a separator,
/// another closer: `f(password=x)`), and is part of it otherwise (`abc)def`). A backslash ends it
/// before a string escape (`\n`, `\"`: the value is inside a quoted string) and escapes any other
/// byte. A template anywhere in it ([`template_at`]: `{{ vault_token }}`) is read through its closer,
/// blanks and all, and the value goes on after it (`{{ a }}{{ b }}` is one value); a statement or a
/// template with no closer on its line runs to the line end. Either way the whole template is in the
/// value, so a long, unclosed or conditional one is redacted whole, never cut to `{{`. A value with a
/// template in it that ends at a blank before another template (`{{ a }} {% if p %}…`) is part of a
/// template line, and runs to the line end too.
fn generic_end(input: &[u8], v: usize) -> usize {
    let mut at = v;
    let limit = v.saturating_add(MAX_QUOTED).min(input.len());
    let mut open: Vec<u8> = Vec::new();
    let mut templated = false;
    loop {
        if at >= limit {
            return limit;
        }
        match template_at(input, at) {
            Some(TemplateEnd::Closed(end)) => {
                at = end.min(limit);
                templated = true;
                continue;
            }
            Some(TemplateEnd::Line(end)) => {
                let end = end.min(limit);
                return if end >= limit { limit } else { trim_end(input, v..end).end };
            }
            None => {}
        }
        let Some(b) = get(input, at) else { break };
        match b {
            b'(' | b'[' | b'{' => open.push(b),
            b')' | b']' | b'}' => {
                let opener = match b {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if open.last() == Some(&opener) {
                    open.pop();
                } else if open.is_empty()
                    && get(input, at.saturating_add(1))
                        .is_none_or(|n| n.is_ascii_whitespace() || GENERIC_STOP.contains(&n) || b")]}\\".contains(&n))
                {
                    break;
                }
            }
            b'\\' => match get(input, at.saturating_add(1)) {
                None | Some(b'"' | b'\'' | b'n' | b'r' | b't' | b'\r' | b'\n') => break,
                Some(_) => {
                    at = at.saturating_add(2);
                    continue;
                }
            },
            _ if is_blank(b) && templated && starts_template(input, skip_blank(input, at)) => {
                let end = line_end(input, at).min(limit);
                return if end >= limit { limit } else { trim_end(input, v..end).end };
            }
            _ if b.is_ascii_whitespace() || GENERIC_STOP.contains(&b) => break,
            _ => {}
        }
        at = at.saturating_add(1);
    }
    at.min(limit)
}

/// A generic value at `v`: quoted (backslash escapes; one line, but backticks may span lines) or an
/// unquoted run ([`generic_end`]). An unquoted run is no hit when it is code ([`is_code`]) or, after a
/// colon, when more words follow it on the line (prose), unless it starts with a template. After a `=`,
/// one of [`SECRET_COMMANDS`] is no hit (`--token=$(gh auth token)`), quoted or not, unless more is
/// joined to it ([`command_value`]).
fn generic_value(input: &[u8], v: usize, sep: Sep, field: &[u8]) -> Value {
    if sep == Sep::Equals
        && let Some(value) = command_value(input, v)
    {
        return value;
    }
    match get(input, v) {
        Some(q) if QUOTES.contains(&q) => quoted_value(input, v, Escape::Backslash, q == b'`', Interp::Literal),
        _ => {
            let end = generic_end(input, v);
            if end == v {
                return (None, end);
            }
            let prose = sep == Sep::Colon && !starts_template(input, v);
            if prose && !get(input, skip_blank(input, end)).is_none_or(|b| b"\r\n,;)]}".contains(&b)) {
                return (None, end);
            }
            let code = is_code(input, v..end, field);
            (if code { None } else { accept(input, v..end, Interp::Literal) }, end)
        }
    }
}

/// The value at `v` if it is one of [`SECRET_COMMANDS`], in double quotes or not: no hit alone, the whole
/// word when the shell joins more to it. A `\` after it may join the next line, so it is a hit too.
fn command_value(input: &[u8], v: usize) -> Option<Value> {
    let quoted = get(input, v) == Some(b'"');
    let mut end = command::end_at(input, v.saturating_add(usize::from(quoted)))?;
    if quoted {
        if get(input, end) != Some(b'"') {
            return None;
        }
        end = end.saturating_add(1);
    }
    let joined = command::joined(input, v, end).or_else(|| (get(input, end) == Some(b'\\') && !quoted).then_some(end));
    // The walk goes on after the command, not after what is joined: that may hold an assignment itself.
    Some((joined.map(|stop| v..stop), end))
}

/// The length of the longest prefix of `value` that is a dotted path of names (`os.environ`).
fn path_len(value: &[u8]) -> usize {
    let mut len = 0;
    let mut at = 0;
    loop {
        let seg = value.get(at..).unwrap_or_default();
        if !seg.first().is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_') {
            return len;
        }
        let n = seg.iter().take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_').count();
        len = at.saturating_add(n);
        if value.get(len) != Some(&b'.') {
            return len;
        }
        at = len.saturating_add(1);
    }
}

/// An unquoted value that is code reading a secret from elsewhere, not a secret. Only values made of
/// names, dots and brackets, with no other byte a secret has, qualify:
///
/// - a call with no arguments: `getpass()`, `vault.read()`;
/// - a call or an index with a string argument, the value stopping at its quote: `os.environ["X"]`,
///   `os.getenv('X')`;
/// - a field of the key's own name on an object: `args.password`, `process.env.PASSWORD`, at least
///   two parts, the first starting with a lower-case letter or `_` (`My.Password` is a hit, and so
///   are `new_password` and `top_secret`).
fn is_code(input: &[u8], range: Range<usize>, field: &[u8]) -> bool {
    let value = input.get(range.clone()).unwrap_or_default();
    let n = path_len(value);
    let (path, rest) = (value.get(..n).unwrap_or_default(), value.get(n..).unwrap_or_default());
    if path.is_empty() {
        return false;
    }
    match rest {
        b"()" => true,
        b"(" | b"[" => get(input, range.end).is_some_and(|q| QUOTES.contains(&q)),
        b"" => {
            let mut parts = path.split(|&b| b == b'.');
            let first = parts.next().unwrap_or_default();
            let last = path.rsplit(|&b| b == b'.').next().unwrap_or_default();
            path.contains(&b'.')
                && first.first().is_some_and(|&b| b.is_ascii_lowercase() || b == b'_')
                && !field.is_empty()
                && last.eq_ignore_ascii_case(field)
        }
        _ => false,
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
            let floor = self.end.min(at).max(at.saturating_sub(MAX_QUOTED));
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

    fn shortest_text(&self) -> usize {
        Assignment(Syntax::Dsn).shortest_text().min(shortest_url(shortest(DB_SCHEMES)))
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

/// Bytes that end a URL: a blank or line end, and these (quotes, angle brackets and backslashes
/// delimit a URL in text, JSON and Markdown).
const URL_STOP: &[u8] = b"\"'`<>\\";

/// Bytes that start a URL's path, query or fragment.
const PATH_START: &[u8] = b"/?#";

/// The length of the shortest URL with a password: a scheme of `scheme` bytes, no user, a password of
/// one byte and no host.
fn shortest_url(scheme: usize) -> usize {
    scheme.saturating_add(b"://".len()).saturating_add(b":".len()).saturating_add(1).saturating_add(b"@".len())
}

/// Finds the password of URLs with a password in their user info (`https://user:pass@host`).
struct Url;

impl Detector for Url {
    fn kind(&self) -> Kind {
        Kind::of::<UrlPassword>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        urls(input, false, hits);
    }

    fn shortest_text(&self) -> usize {
        shortest_url(1)
    }
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-'
}

/// Pushes the password of each URL whose scheme is (`db`) or is not a database's.
///
/// A URL ends at a blank, a line end or a [`URL_STOP`] byte. Its user info runs from `://` to the
/// last `@` of the authority, which ends at the first `/`, `?` or `#` after an `@` (or, with no `@`,
/// at the URL's end). The user runs to the first `:` of the user info and the password from there to
/// that `@`. So a password with an unescaped `@`, `:`, `/`, `?` or `#` is covered
/// (`postgres://app:1234#abcd@db/app`), an `@` in the path or query after the host is not taken for
/// it, and an `@` in the user is part of it. A user holding `/`, `?`, `#` or `[` is none: the path
/// or an IPv6 host started first (`https://host/@x:y`, `http://[::1]:8080/x@y`). A `host:port` with no
/// `@` after it is no password; with one (`https://host:8443/@me`) the digits may be a password
/// and are redacted. A URL with a user and no password is no hit.
fn urls(input: &[u8], db: bool, hits: &mut Hits) {
    let pass = hits.pass();
    let mut at = 0;
    while !hits.overflowed() {
        let Some(sep) = pass.anchored(input, |anchors| anchors.next(input, at, Class::URL)) else { return };
        let authority = sep.saturating_add(3);
        at = authority;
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
        let ends_url = |b: u8| b.is_ascii_whitespace() || URL_STOP.contains(&b);
        let url_limit = sep.saturating_add(MAX_QUOTED).min(input.len());
        let colon = skip_bounded(input, authority, MAX_QUOTED, |b| !ends_url(b) && !b":[".contains(&b) && !PATH_START.contains(&b));
        at = colon.min(url_limit);
        if get(input, colon) != Some(b':') {
            continue;
        }
        let first = colon.saturating_add(1);
        let p_limit = first.saturating_add(MAX_QUOTED).min(input.len());
        let (mut p, mut last_at) = (first, None);
        while p < p_limit {
            let Some(b) = get(input, p) else { break };
            if ends_url(b) || (last_at.is_some() && PATH_START.contains(&b)) {
                break;
            }
            if b == b'@' {
                last_at = Some(p);
            }
            p = p.saturating_add(1);
        }
        let Some(userinfo_end) = last_at else {
            // No `@` to the URL's end: a `host:port`, and no URL after it here has a password.
            at = p;
            continue;
        };
        at = userinfo_end.saturating_add(1);
        if let Some(range) = accept(input, first..userinfo_end, Interp::Literal) {
            push_value(input, range, hits);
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
        if hits.field().is_some_and(|field| field.holds(self.0)) && input.len() < MAX_QUOTED {
            header_value(input, trim_end(input, 0..input.len()), self.0, false, hits);
        }
    }

    /// The name, a colon and a value of one byte, or a cookie with one.
    fn shortest_text(&self) -> usize {
        let name = HEADERS.iter().filter(|(_, kind)| *kind == self.0).map(|(name, _)| name.len()).min().unwrap_or(0);
        let cookie = shortest(SESSION_COOKIE_ENDS).min(SESSION_COOKIE_PART.len()).saturating_add(b"=".len());
        let value = if self.0 == HeaderKind::Cookie { cookie.saturating_add(1) } else { 1 };
        name.saturating_add(b":".len()).saturating_add(value)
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

/// The family of the header `name`, in any case.
fn header_kind(name: &[u8]) -> Option<HeaderKind> {
    HEADERS.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|&(_, kind)| kind)
}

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

/// Pushes what is secret in each header of family `which`: by [`line_headers`], and what only
/// [`quoted_headers`] reads. Neither skips what the other found: overlapping hits become one finding.
fn headers(input: &[u8], which: HeaderKind, hits: &mut Hits) {
    let pass = hits.pass();
    pass.anchored(input, |anchors| {
        if let Some(first) = line_headers(input, anchors, which, hits) {
            hits.read_again();
            quoted_headers(input, anchors, first, which, hits);
        }
    });
}

/// Pushes the credentials of each header of family `which`. A header value is the rest of its line
/// (headers do not span lines), up to a quote or a backslash so a header inside a quoted string
/// (`"Authorization: Bearer …\r\n"`) ends where the string's escape starts; a quoted value is the
/// inside of its quotes. After a name in quotes, the brackets and commas of JSON at the ends of a hit are
/// left out of it ([`without_json`]), and nothing else is. Gives where the first name of a header of any
/// family is.
fn line_headers(input: &[u8], anchors: &Anchors, which: HeaderKind, hits: &mut Hits) -> Option<usize> {
    let mut at = 0;
    let mut first = None;
    while at < input.len() && !hits.overflowed() {
        let Some((token, end)) = next_hinted(input, anchors, at, Class::HEADER) else { break };
        at = end;
        let start = after_escape(input, token, end);
        let name = input.get(start..end).unwrap_or_default();
        let Some(kind) = header_kind(name) else { continue };
        first = first.or(Some(token));
        let mut p = end;
        let mut lead = before(input, start);
        let quoted_name = lead.is_some_and(|q| QUOTES.contains(&q) && get(input, end) == Some(q));
        if quoted_name {
            p = p.saturating_add(1);
            lead = before(input, start.saturating_sub(1));
        }
        // Not part of a URL (`https://x-access-token:…@`) or of a longer name. Blanks may come before
        // the colon: Jackson pretty-prints `"Authorization" : "…"`.
        p = skip_blank(input, p);
        if lead.is_some_and(|b| b"/:@=?&%".contains(&b)) || get(input, p) != Some(b':') {
            continue;
        }
        let v = skip_blank(input, p.saturating_add(1));
        // A cookie value may be quoted, so a cookie header runs on past a `"`.
        let stops: &[u8] = if kind == HeaderKind::Cookie { b"'`\\" } else { b"\"'`\\" };
        let (region, resume, capped, json) = match get(input, v) {
            Some(q) if QUOTES.contains(&q) => {
                let quoted = quoted(input, v, Escape::Backslash, false);
                let capped = !quoted.closed && quoted.inner.len() >= MAX_QUOTED;
                (trim_end(input, quoted.inner), quoted.end, capped, false)
            }
            _ => {
                let end = skip_bounded(input, v, MAX_QUOTED, |b| !is_line_end(b) && !stops.contains(&b));
                let capped = end.saturating_sub(v) >= MAX_QUOTED;
                (trim_end(input, v..end), end, capped, quoted_name)
            }
        };
        at = at.max(resume);
        if !capped && kind == which {
            header_value(input, region, kind, json, hits);
        }
    }
    first
}

/// Pushes the credentials of each header of family `which` whose name is in quotes, in JSON or in JSON in a
/// string (`\"Authorization\": \"Bearer …\"`): also `"Authorization": ["Bearer …"]` and
/// `{"name": "Authorization", "value": "Bearer …"}`. It goes on in each value, so it also reads a header
/// that [`line_headers`] took for a part of the one before it in the line. No header's name is before `first`.
fn quoted_headers(input: &[u8], anchors: &Anchors, first: usize, which: HeaderKind, hits: &mut Hits) {
    let mut at = first;
    // How far the strings under cookie headers are read, by the quotes of the header's name.
    let mut read: std::collections::BTreeMap<(Quote, Option<u8>), usize> = std::collections::BTreeMap::new();
    while at < input.len() && !hits.overflowed() {
        let Some((token, end)) = next_hinted(input, anchors, at, Class::HEADER) else { return };
        at = end;
        let start = after_escape(input, token, end);
        if !before(input, start).is_some_and(|b| QUOTES.contains(&b)) || input.get(start..end).and_then(header_kind) != Some(which) {
            continue;
        }
        let Some(quote) = Quote::around(input, start..end) else { continue };
        let container = container_after(input, end, quote);
        if let Some(open) = container.filter(|_| which == HeaderKind::Cookie) {
            // Only the names of session cookies count, so every string in it can be read, but not again for
            // a list or object under a name in the same quotes in it.
            let read = read.entry((quote, before(input, start))).or_insert(0);
            if open >= *read {
                *read = strings_in(input, open, quote, |string| header_value(input, trim_end(input, string), which, false, hits));
            }
            continue;
        }
        let values = match container {
            Some(open) => header_values(input, open, quote),
            None => member_value(input, end, quote).or_else(|| paired_value(input, start..end, quote)).into_iter().collect(),
        };
        for value in values {
            header_value(input, trim_end(input, value), which, false, hits);
        }
    }
}

/// `range`, the unquoted value of a JSON member, without the JSON around it: commas and closing brackets
/// opened before it at its end, and with `openers` also the brackets it starts with and their closers.
fn without_json(input: &[u8], range: Range<usize>, openers: bool) -> Range<usize> {
    let Range { mut start, mut end } = range;
    if starts_template(input, start) {
        return start..end;
    }
    // Per kind of bracket: how many the rest opens and closes.
    let (mut square, mut curly) = ((0usize, 0usize), (0usize, 0usize));
    for at in start..end {
        let count = match get(input, at) {
            Some(b'[') => &mut square.0,
            Some(b']') => &mut square.1,
            Some(b'{') => &mut curly.0,
            Some(b'}') => &mut curly.1,
            _ => continue,
        };
        *count = count.saturating_add(1);
    }
    while start < end {
        let last = before(input, end);
        let closed = match last {
            Some(b']') => Some(&mut square),
            Some(b'}') => Some(&mut curly),
            _ => None,
        };
        if last.is_some_and(|b| b == b',' || is_blank(b)) {
            end = end.saturating_sub(1);
            continue;
        }
        if let Some((_, closers)) = closed.filter(|(opened, closers)| closers > opened) {
            *closers = closers.saturating_sub(1);
            end = end.saturating_sub(1);
            continue;
        }
        let (first, closer) = match get(input, start) {
            Some(b'[') if openers => (&mut square, b']'),
            Some(b'{') if openers => (&mut curly, b'}'),
            Some(b' ' | b'\t') if openers => {
                start = start.saturating_add(1);
                continue;
            }
            _ => break,
        };
        if first.0 <= first.1 && last != Some(closer) {
            break;
        }
        first.0 = first.0.saturating_sub(1);
        start = start.saturating_add(1);
    }
    start..end
}

/// Pushes what is secret in the value of a header of family `kind`.
/// `json` says it is the unquoted value of a JSON member, so a hit may end in the JSON around it.
fn header_value(input: &[u8], region: Range<usize>, kind: HeaderKind, json: bool, hits: &mut Hits) {
    let mut push = |range: Range<usize>| {
        let range = if json { accept(input, without_json(input, range, true), Interp::Literal) } else { Some(range) };
        if let Some(range) = range {
            push_value(input, range, hits);
        }
    };
    match kind {
        HeaderKind::Authorization => {
            if let Some(range) = credentials(input, region) {
                push(range);
            }
        }
        HeaderKind::ApiKey => {
            let blank = input.get(region.clone()).is_some_and(|r| r.iter().any(|&b| is_blank(b)));
            if !blank && let Some(range) = accept(input, region, Interp::Literal) {
                push(range);
            }
        }
        HeaderKind::Cookie => cookies(input, region, json, hits),
    }
}

/// The credentials of an `Authorization` value: after a known scheme (`Bearer x` → `x`, the rest
/// of the value for schemes with parameters such as `Digest`), or the whole value when it is one
/// word. Two words or more with no known scheme first are prose: no hit.
fn credentials(input: &[u8], region: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(region.clone())?;
    let Some(space) = value.iter().position(|&b| is_blank(b)) else {
        // `Authorization: Bearer` alone names a scheme and holds no credentials.
        return if AUTH_SCHEMES.contains(&value.to_ascii_lowercase().as_slice()) { None } else { accept(input, region, Interp::Literal) };
    };
    let scheme = value.get(..space)?.to_ascii_lowercase();
    if !AUTH_SCHEMES.contains(&scheme.as_slice()) {
        return None;
    }
    accept(input, skip_blank(input, region.start.saturating_add(space))..region.end, Interp::Literal)
}

/// In the name of a session cookie: `session`, `PHPSESSID`, `_gh_sess`.
const SESSION_COOKIE_PART: &[u8] = b"sess";
/// At the end of the name of a cookie that holds a session or a credential.
const SESSION_COOKIE_ENDS: &[&[u8]] = &[b"auth", b"jwt", b"sid", b"token"];

/// Cookie names that hold a session or a credential: with [`SESSION_COOKIE_PART`] in them, or ending
/// in one of [`SESSION_COOKIE_ENDS`], in any case.
fn is_session_cookie(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.windows(SESSION_COOKIE_PART.len()).any(|w| w == SESSION_COOKIE_PART) || SESSION_COOKIE_ENDS.iter().any(|s| lower.ends_with(s))
}

/// Pushes the value of each session cookie in a `Cookie` or `Set-Cookie` value (`a=1; sid=…`).
/// With `json`, a value that no quote ends may end in the JSON around it.
fn cookies(input: &[u8], region: Range<usize>, json: bool, hits: &mut Hits) {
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
        // Read no further than the cookie, or each of many would read those after it too (#117).
        let cookie = input.get(..part.end).unwrap_or_default();
        // In JSON text the quotes of a quoted cookie are escaped (`sid=\"…\"`): the backslashes before a
        // quote belong to it, not to the value.
        let quote = skip(cookie, v, |b| b == b'\\');
        let quoted = get(cookie, quote) == Some(b'"');
        let start = if quoted { quote.saturating_add(1) } else { v };
        let mut stop = skip(cookie, start, |b| b != b'"' && (quoted || !b.is_ascii_whitespace())).min(part.end);
        if get(cookie, stop) == Some(b'"') {
            while stop > start && before(cookie, stop) == Some(b'\\') {
                stop = stop.saturating_sub(1);
            }
        }
        let mut value = start..stop;
        if json && get(input, stop) != Some(b'"') {
            value = without_json(input, value, false);
        }
        if let Some(range) = accept(input, value, Interp::Literal) {
            push_value(input, range, hits);
        }
    }
}

mod command;
mod field;
mod rust_type;

pub use field::Field;
use field::{
    Quote, container_after, header_values, is_count, is_listed_secret, list_after, list_strings, member_value, number_at, paired_value,
    strings_in,
};

#[cfg(test)]
mod tests;

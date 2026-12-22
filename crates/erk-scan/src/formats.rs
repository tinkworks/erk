//! Detectors for provider keys with a fixed format: a literal prefix, then a body of one character
//! class with a bounded length. Each is a [`Format`], one per line in `formats!`.
//!
//! Patterns are kept tight to hold false positives down:
//!
//! - the prefix must not directly follow a letter, a digit or `_` (so it is not the middle of a word);
//! - the body is the whole run of its character class and its length must be within bounds, so a
//!   longer or shorter run is no hit;
//! - the byte after the body must not be a letter, a digit or `_`.
//!
//! Two exceptions find keys glued to text (#109), only for a format that can be cut exactly: its
//! body has one length and a class with no separator, and its prefix is distinctive (four bytes or
//! more with a `_`, such as `ghp_`, or five or more with a byte that is no letter or digit, such as
//! `glptt-`; not `sk-`, `hf_`, `key-`, `AKIA`). Such a prefix is no part of a word, so:
//!
//! - a run longer than the body is cut after a full body when a distinctive prefix starts right
//!   there: `ghp_<36>ghp_<36>` is two keys;
//! - the prefix may follow a letter, a digit or `_` (`xghp_<36>`, or the second key above) if the
//!   body holds both a letter and a digit. An identifier that happens to hold `ghp_` and then exactly
//!   36 letters and digits is camel case with no digit, or longer; a random body of 32 bytes or more
//!   lacks one of the two about once in a few hundred, where the entropy detector still reads it.
//!
//! JWTs, private key blocks and GitLab routable PATs have their own detectors ([`Jwt`],
//! [`PrivateKeyBlock`], [`GitlabPat`]). `README.md` lists every format and is checked against this
//! file by a test.
//!
//! One walk of the text finds the prefixes of every format (`index.rs`). Scanning does no more than
//! linear work per prefix found and never reads past the input.

use std::ops::Range;
use std::sync::OnceLock;

use crate::detect::{Detector, Hits};
use crate::index::Index;
use crate::report::{Kind, KindName};

/// The characters a key's body is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// `A-Za-z0-9`
    Alnum,
    /// `A-Za-z0-9-`
    AlnumDash,
    /// `A-Za-z0-9/`
    AlnumSlash,
    /// `0-9a-f`
    Hex,
    /// `0-9a-f-`
    HexDash,
    /// `A-Z0-9`
    UpperAlnum,
    /// `A-Za-z0-9_-`
    UrlSafe,
    /// `A-Za-z0-9_-/`
    UrlSafeSlash,
    /// `A-Za-z0-9_-.`
    UrlSafeDot,
}

impl Class {
    /// Every byte of the class, in a fixed order (tests build example bodies from it).
    pub(crate) const fn alphabet(self) -> &'static [u8] {
        match self {
            Self::Alnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            Self::AlnumDash => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-",
            Self::AlnumSlash => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/",
            Self::Hex => b"0123456789abcdef",
            Self::HexDash => b"0123456789abcdef-",
            Self::UpperAlnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            Self::UrlSafe => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
            Self::UrlSafeSlash => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-/",
            Self::UrlSafeDot => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.",
        }
    }

    fn contains(self, byte: u8) -> bool {
        match self {
            Self::Alnum => byte.is_ascii_alphanumeric(),
            Self::AlnumDash => byte.is_ascii_alphanumeric() || byte == b'-',
            Self::AlnumSlash => byte.is_ascii_alphanumeric() || byte == b'/',
            Self::Hex => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            Self::HexDash => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || byte == b'-',
            Self::UpperAlnum => byte.is_ascii_digit() || byte.is_ascii_uppercase(),
            Self::UrlSafe => is_url_safe(byte),
            Self::UrlSafeSlash => is_url_safe(byte) || byte == b'/',
            Self::UrlSafeDot => is_url_safe(byte) || byte == b'.',
        }
    }

    /// True if the class has a byte that is not a word byte, so a prefix can start inside a run.
    fn has_separator(self) -> bool {
        self.alphabet().iter().any(|&b| !is_word(b))
    }
}

fn is_url_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// A letter, a digit or `_`.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// One provider key format.
pub(crate) struct Format {
    pub(crate) kind: Kind,
    /// The key starts with one of these.
    pub(crate) prefixes: &'static [&'static [u8]],
    pub(crate) class: Class,
    /// The body's length, in bytes, after the prefix.
    pub(crate) body: Range<usize>,
}

impl Format {
    fn max_body(&self) -> usize {
        self.body.end.saturating_sub(1)
    }

    /// The body length when there is just one and the class has no separator, so a longer run can be
    /// cut after it (#109).
    fn exact_body(&self) -> Option<usize> {
        (self.body.len() == 1 && !self.class.has_separator()).then_some(self.body.start)
    }

    /// True if a key that starts with `prefix` may follow a word byte or end where another key starts
    /// (see the module docs).
    fn glues(&self, prefix: &[u8]) -> bool {
        self.exact_body().is_some() && is_distinctive(prefix)
    }
}

/// A prefix that is no part of a word: four bytes or more with a `_`, or five or more with a byte
/// that is no letter or digit.
fn is_distinctive(prefix: &[u8]) -> bool {
    let separated = prefix.iter().any(|b| !b.is_ascii_alphanumeric());
    (prefix.len() >= 4 && prefix.contains(&b'_')) || (prefix.len() >= 5 && separated)
}

/// The prefixes of the formats that glue ([`Format::glues`]), so a run of one format can be cut
/// where a key of another starts.
fn glue_prefixes() -> &'static [&'static [u8]] {
    static PREFIXES: OnceLock<Vec<&'static [u8]>> = OnceLock::new();
    PREFIXES.get_or_init(|| formats().iter().flat_map(|f| f.prefixes.iter().copied().filter(|p| f.glues(p))).collect())
}

/// True if a key of a format that glues starts at `at`: its prefix is there.
fn glue_prefix_at(input: &[u8], at: usize) -> bool {
    input.get(at..).is_some_and(|rest| glue_prefixes().iter().any(|p| rest.starts_with(p)))
}

/// True if `body` holds a letter and a digit.
fn mixed(body: &[u8]) -> bool {
    body.iter().any(u8::is_ascii_alphabetic) && body.iter().any(u8::is_ascii_digit)
}

/// The length of the run of `class` bytes at `at`, counting at most `limit`.
fn run_len(input: &[u8], at: usize, class: Class, limit: usize) -> usize {
    input.get(at..).unwrap_or_default().iter().take(limit).take_while(|&&b| class.contains(b)).count()
}

fn follows_word(input: &[u8], at: usize) -> bool {
    at.checked_sub(1).and_then(|prev| input.get(prev)).is_some_and(|&b| is_word(b))
}

impl Format {
    /// The end of the key whose prefix, one that glues or not, is at `start`, if it is a key, and
    /// where the search for this format's next prefix goes on.
    fn key_at(&self, input: &[u8], start: usize, prefix_len: usize, glues: bool) -> (Option<usize>, usize) {
        let mut at = start.saturating_add(1);
        let after_word = follows_word(input, start);
        if after_word && !glues {
            return (None, at);
        }
        let body_start = start.saturating_add(prefix_len);
        let run = run_len(input, body_start, self.class, self.max_body().saturating_add(1));
        let mut end = body_start.saturating_add(run);
        let mut ok = self.body.contains(&run) && !input.get(end).is_some_and(|&b| is_word(b));
        if !ok
            && glues
            && let Some(exact) = self.exact_body()
            && run >= exact
            && glue_prefix_at(input, body_start.saturating_add(exact))
        {
            // A full body, then another key: `ghp_<36>ghp_<36>`.
            end = body_start.saturating_add(exact);
            ok = true;
        }
        if ok && after_word {
            ok = mixed(input.get(body_start..end).unwrap_or_default());
        }
        if ok {
            return (Some(end), end);
        }
        if !self.class.has_separator() && !glues {
            // A prefix inside this run follows a word byte, so it cannot start a key either.
            at = at.max(end);
        }
        (None, at)
    }
}

/// A text a key starts with, and whose key it then is.
#[derive(Clone, Copy)]
struct Start {
    /// The detector's place in [`detectors`].
    detector: usize,
    text: &'static [u8],
    /// [`Format::glues`] of this prefix.
    glues: bool,
}

/// The places in [`detectors`] after the formats'.
#[derive(Clone, Copy, Debug)]
enum Special {
    Jwt,
    PrivateKeyBlock,
    GitlabPat,
}

impl Special {
    const ALL: [(Self, &'static [u8]); 3] = [(Self::Jwt, JWT_START), (Self::PrivateKeyBlock, BEGIN), (Self::GitlabPat, GITLAB_PREFIX)];

    fn index(self, formats: usize) -> usize {
        formats.saturating_add(self as usize)
    }
}

/// Every text a provider key starts with, and what reads the key there.
pub(crate) struct KeyStarts {
    starts: Vec<Start>,
    formats: Vec<Format>,
}

pub(crate) fn key_starts() -> KeyStarts {
    let formats = formats();
    let mut starts = Vec::new();
    for (detector, format) in formats.iter().enumerate() {
        starts.extend(format.prefixes.iter().map(|&text| Start { detector, text, glues: format.glues(text) }));
    }
    let special = Special::ALL.iter().map(|&(special, text)| Start { detector: special.index(formats.len()), text, glues: false });
    starts.extend(special);
    KeyStarts { starts, formats }
}

impl KeyStarts {
    /// The texts, in order; the other methods take a text's place in it.
    pub(crate) fn texts(&self) -> impl Iterator<Item = &'static [u8]> {
        self.starts.iter().map(|start| start.text)
    }

    pub(crate) fn len(&self) -> usize {
        self.starts.len()
    }

    /// How many detectors there are.
    pub(crate) fn detectors(&self) -> usize {
        self.formats.len().saturating_add(Special::ALL.len())
    }

    /// The place in [`detectors`] of the detector whose key starts with the text at `which`.
    pub(crate) fn detector(&self, which: usize) -> Option<usize> {
        self.starts.get(which).map(|start| start.detector)
    }

    /// Reads the key whose text at `which` is at `start` of `input`: its end, if it is a key, and where
    /// its detector looks for the next one. A detector reads its own starts in turn, as it would alone,
    /// so one detector's key never hides another's.
    pub(crate) fn key_at(&self, input: &[u8], start: usize, which: usize) -> (Option<usize>, usize) {
        let Some(&Start { detector, text, glues }) = self.starts.get(which) else { return (None, start.saturating_add(1)) };
        match self.formats.get(detector) {
            Some(format) => format.key_at(input, start, text.len(), glues),
            None if text == JWT_START => Jwt::key_at(input, start),
            None if text == BEGIN => PrivateKeyBlock::key_at(input, start),
            None => GitlabPat::key_at(input, start),
        }
    }
}

/// True if `text` is the prefix of a format, with no body.
pub(crate) fn is_prefix(text: &[u8]) -> bool {
    static PREFIXES: OnceLock<Vec<&'static [u8]>> = OnceLock::new();
    PREFIXES.get_or_init(|| formats().iter().flat_map(|f| f.prefixes.iter().copied()).collect()).contains(&text)
}

/// Pushes the keys of the detector at `detector` of [`detectors`], in input order. Stops only once a
/// hit was refused: the scan then fails, so no secret is left unredacted.
fn push_keys(input: &[u8], detector: usize, hits: &mut Hits) {
    Index::with(input, hits, |index, hits| {
        for key in index.keys(detector) {
            if hits.overflowed() {
                return;
            }
            hits.push(key.clone());
        }
    });
}

/// A [`Format`] as a [`Detector`].
struct Fixed {
    kind: Kind,
    /// Its place in [`detectors`].
    index: usize,
}

impl Detector for Fixed {
    fn kind(&self) -> Kind {
        self.kind
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        push_keys(input, self.index, hits);
    }
}

macro_rules! formats {
    ($($ty:ident $name:literal [$($prefix:literal),+] $class:ident $min:literal..=$max:literal,)+) => {
        $(
            struct $ty;
            impl KindName for $ty {
                const NAME: &'static str = $name;
            }
        )+

        /// Every fixed-prefix format, in the order of the table in `README.md`.
        pub(crate) fn formats() -> Vec<Format> {
            vec![$(
                Format {
                    kind: Kind::of::<$ty>(),
                    prefixes: &[$($prefix),+],
                    class: Class::$class,
                    body: $min..$max + 1,
                },
            )+]
        }
    };
}

// One format per line: type, kind name, prefixes, body class, body length. Keep the README table
// in step (a test checks it).
formats! {
    AgeSecretKey "age-secret-key" [b"AGE-SECRET-KEY-1"] UpperAlnum 58..=58,
    AnthropicAdminKey "anthropic-admin-key" [b"sk-ant-admin01-"] UrlSafe 80..=120,
    AnthropicApiKey "anthropic-api-key" [b"sk-ant-api03-"] UrlSafe 80..=120,
    AwsAccessKeyId "aws-access-key-id" [b"AKIA", b"ASIA", b"ABIA", b"ACCA"] UpperAlnum 16..=16,
    DatabricksToken "databricks-token" [b"dapi"] Hex 32..=32,
    DigitaloceanToken "digitalocean-token" [b"dop_v1_"] Hex 64..=64,
    DiscordWebhook "discord-webhook" [b"https://discord.com/api/webhooks/"] UrlSafeSlash 80..=100,
    DopplerToken "doppler-token" [b"dp.pt."] Alnum 43..=43,
    GithubFineGrainedPat "github-fine-grained-pat" [b"github_pat_"] UrlSafe 82..=82,
    GithubOauthToken "github-oauth-token" [b"gho_"] Alnum 36..=36,
    GithubPat "github-pat" [b"ghp_"] Alnum 36..=36,
    GithubRefreshToken "github-refresh-token" [b"ghr_"] Alnum 36..=36,
    GithubServerToken "github-server-token" [b"ghs_"] Alnum 36..=36,
    GithubUserToken "github-user-token" [b"ghu_"] Alnum 36..=36,
    GitlabRunnerToken "gitlab-runner-token" [b"glrt-"] UrlSafe 20..=20,
    GitlabTriggerToken "gitlab-trigger-token" [b"glptt-"] Hex 40..=40,
    GoogleApiKey "google-api-key" [b"AIza"] UrlSafe 35..=35,
    GoogleOauthAccessToken "google-oauth-access-token" [b"ya29."] UrlSafe 20..=300,
    GoogleOauthClientSecret "google-oauth-client-secret" [b"GOCSPX-"] UrlSafe 28..=28,
    GroqApiKey "groq-api-key" [b"gsk_"] Alnum 52..=52,
    HashicorpVaultToken "hashicorp-vault-token" [b"hvs."] UrlSafe 90..=120,
    HuggingfaceToken "huggingface-token" [b"hf_"] Alnum 34..=34,
    LinearApiKey "linear-api-key" [b"lin_api_"] Alnum 40..=40,
    MailgunApiKey "mailgun-api-key" [b"key-"] Hex 32..=32,
    NpmToken "npm-token" [b"npm_"] Alnum 36..=36,
    OpenaiApiKey "openai-api-key" [b"sk-"] Alnum 48..=48,
    OpenaiProjectKey "openai-project-key" [b"sk-proj-"] UrlSafe 40..=200,
    PostmanApiKey "postman-api-key" [b"PMAK-"] HexDash 59..=59,
    PulumiToken "pulumi-token" [b"pul-"] Hex 40..=40,
    PypiToken "pypi-token" [b"pypi-AgEIcHlwaS5vcmc"] UrlSafe 50..=200,
    ReplicateToken "replicate-token" [b"r8_"] Alnum 37..=37,
    SendgridApiKey "sendgrid-api-key" [b"SG."] UrlSafeDot 66..=66,
    ShopifyToken "shopify-token" [b"shpat_", b"shpca_", b"shppa_", b"shpss_"] Hex 32..=32,
    SlackAppToken "slack-app-token" [b"xapp-"] AlnumDash 24..=100,
    SlackBotToken "slack-bot-token" [b"xoxb-"] AlnumDash 24..=100,
    SlackUserToken "slack-user-token" [b"xoxp-"] AlnumDash 24..=100,
    SlackWebhook "slack-webhook" [b"https://hooks.slack.com/services/"] AlnumSlash 24..=80,
    SquareAccessToken "square-access-token" [b"sq0atp-"] UrlSafe 22..=22,
    StripeRestrictedKey "stripe-restricted-key" [b"rk_live_"] Alnum 24..=99,
    StripeSecretKey "stripe-secret-key" [b"sk_live_"] Alnum 24..=99,
    StripeWebhookSecret "stripe-webhook-secret" [b"whsec_"] Alnum 32..=64,
    TwilioApiKey "twilio-api-key" [b"SK"] Hex 32..=32,
}

/// A JSON Web Token: three dot-separated base64url parts, the first two starting `eyJ` (`{"`).
pub(crate) struct Jwt;

impl KindName for Jwt {
    const NAME: &'static str = "jwt";
}

/// The longest part of a JWT the detector follows; a longer part is no hit.
const JWT_PART_LIMIT: usize = 4096;
const JWT_MIN_HEADER: usize = 8;
const JWT_MIN_PAYLOAD: usize = 8;
const JWT_MIN_SIGNATURE: usize = 10;

/// Base64 of `{"`.
const JWT_START: &[u8] = b"eyJ";

impl Jwt {
    /// The end of the token that starts with the `eyJ` at `start`, if it is one, and where the search
    /// goes on.
    fn key_at(input: &[u8], start: usize) -> (Option<usize>, usize) {
        let at = start.saturating_add(1);
        if start.checked_sub(1).and_then(|p| input.get(p)).is_some_and(|&b| is_url_safe(b)) {
            return (None, at);
        }
        let header = run_len(input, start, Class::UrlSafe, JWT_PART_LIMIT.saturating_add(1));
        let dot1 = start.saturating_add(header);
        // Another `eyJ` inside this first part follows a url-safe byte, so the search skips the part.
        let miss = (None, at.max(dot1));
        if !(JWT_MIN_HEADER..=JWT_PART_LIMIT).contains(&header) || input.get(dot1) != Some(&b'.') {
            return miss;
        }
        let payload_start = dot1.saturating_add(1);
        if input.get(payload_start..payload_start.saturating_add(3)) != Some(JWT_START) {
            return miss;
        }
        let payload = run_len(input, payload_start, Class::UrlSafe, JWT_PART_LIMIT.saturating_add(1));
        let dot2 = payload_start.saturating_add(payload);
        if !(JWT_MIN_PAYLOAD..=JWT_PART_LIMIT).contains(&payload) || input.get(dot2) != Some(&b'.') {
            return miss;
        }
        let sig_start = dot2.saturating_add(1);
        let sig = run_len(input, sig_start, Class::UrlSafe, JWT_PART_LIMIT.saturating_add(1));
        let end = sig_start.saturating_add(sig);
        if (JWT_MIN_SIGNATURE..=JWT_PART_LIMIT).contains(&sig) { (Some(end), end) } else { miss }
    }
}

impl Detector for Jwt {
    fn kind(&self) -> Kind {
        Kind::of::<Self>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        push_keys(input, Special::Jwt.index(formats().len()), hits);
    }
}

/// A PEM private key: `-----BEGIN ... PRIVATE KEY-----`, its body and, when present, the
/// `-----END ... PRIVATE KEY-----` line. A header with no body (a mention in prose) is no hit. A key
/// cut off before its END line is redacted to the end of its body.
pub(crate) struct PrivateKeyBlock;

impl KindName for PrivateKeyBlock {
    const NAME: &'static str = "private-key-block";
}

const BEGIN: &[u8] = b"-----BEGIN ";
const END: &[u8] = b"-----END ";
const DASHES: &[u8] = b"-----";
const PRIVATE_KEY: &[u8] = b"PRIVATE KEY";
/// The longest body followed after a BEGIN line (a 16384-bit RSA key is under 10 KiB).
const KEY_BODY_LIMIT: usize = 64 * 1024;
const KEY_MIN_BODY: usize = 16;
/// The longest label between `BEGIN ` and `-----`.
const KEY_LABEL_LIMIT: usize = 40;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The length of the PEM body at the start of `body`: base64, line ends and `Name: value` header
/// lines (a space only after a colon), so prose after a header is not part of it.
fn pem_body_len(body: &[u8]) -> usize {
    let mut prev = b'\n';
    body.iter()
        .take(KEY_BODY_LIMIT)
        .take_while(|&&b| {
            let ok = b.is_ascii_alphanumeric() || b"+/=:,.-_\r\n".contains(&b) || (b == b' ' && prev == b':');
            prev = b;
            ok
        })
        .count()
}

impl PrivateKeyBlock {
    /// The end of the block that starts at `start`, if it is one, and where the search goes on.
    fn key_at(input: &[u8], start: usize) -> (Option<usize>, usize) {
        let end = Self::block_end(input, start);
        (end, end.unwrap_or(start.saturating_add(1)))
    }

    /// The end of the block that starts at `start`, if it is one.
    pub(crate) fn block_end(input: &[u8], start: usize) -> Option<usize> {
        let label_start = start.saturating_add(BEGIN.len());
        let rest = input.get(label_start..)?;
        let window = rest.get(..rest.len().min(KEY_LABEL_LIMIT.saturating_add(DASHES.len())))?;
        let label_len = find(window, DASHES)?;
        let label = window.get(..label_len)?;
        if !label.ends_with(PRIVATE_KEY) || !label.iter().all(|&b| b.is_ascii_uppercase() || b == b' ') {
            return None;
        }
        let body_start = label_start.saturating_add(label_len).saturating_add(DASHES.len());
        let body = input.get(body_start..)?;
        if !body.starts_with(b"\n") && !body.starts_with(b"\r\n") {
            return None;
        }
        let run = pem_body_len(body);
        // The run stops at the space of `-----END `, so look a marker's length past it.
        let searched = body.get(..run.saturating_add(END.len()).min(body.len()))?;
        let (content, end) = match find(searched, END) {
            Some(footer) => {
                let after = body.get(footer.saturating_add(END.len())..)?;
                let close = find(after.get(..after.len().min(KEY_LABEL_LIMIT.saturating_add(DASHES.len())))?, DASHES);
                let footer_end = close.map_or(run, |c| footer.saturating_add(END.len()).saturating_add(c).saturating_add(DASHES.len()));
                (body.get(..footer)?, footer_end)
            }
            None => (body.get(..run)?, run),
        };
        let content_len = content.iter().filter(|b| !b.is_ascii_whitespace()).count();
        (content_len >= KEY_MIN_BODY).then(|| body_start.saturating_add(end))
    }
}

impl Detector for PrivateKeyBlock {
    fn kind(&self) -> Kind {
        Kind::of::<Self>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        push_keys(input, Special::PrivateKeyBlock.index(formats().len()), hits);
    }
}

/// A GitLab personal access token: the classic `glpat-` plus 20 URL-safe bytes, or a routable token
/// with a 27-300 byte payload and either a versioned `.<2 lower-alnum>.<9 lower-alnum>` suffix or an
/// unversioned `.<9 lower-alnum>` suffix.
pub(crate) struct GitlabPat;

impl KindName for GitlabPat {
    const NAME: &'static str = "gitlab-pat";
}

const GITLAB_PREFIX: &[u8] = b"glpat-";
const GITLAB_CLASSIC_LEN: usize = 20;
const GITLAB_PAYLOAD_MIN: usize = 27;
const GITLAB_PAYLOAD_MAX: usize = 300;
const GITLAB_SUFFIX_LEN: usize = 9;

fn is_lower_alnum(byte: u8) -> bool {
    byte.is_ascii_digit() || byte.is_ascii_lowercase()
}

/// The length of the run of lower-case ASCII letters and digits at `at`, counting at most `limit`.
fn lower_alnum_run(input: &[u8], at: usize, limit: usize) -> usize {
    input.get(at..).unwrap_or_default().iter().take(limit).take_while(|&&b| is_lower_alnum(b)).count()
}

impl GitlabPat {
    /// The end of the token whose `glpat-` is at `start`, if it is one, and where the search goes on.
    fn key_at(input: &[u8], start: usize) -> (Option<usize>, usize) {
        let at = start.saturating_add(1);
        if follows_word(input, start) {
            return (None, at);
        }
        let body_start = start.saturating_add(GITLAB_PREFIX.len());
        let payload = run_len(input, body_start, Class::UrlSafe, GITLAB_PAYLOAD_MAX.saturating_add(1));
        let after = body_start.saturating_add(payload);
        // A dot is a non-word boundary, so a classic 20-byte token before one is still a hit. A
        // 27-300 byte payload before a dot must have a valid routable suffix to hit; a 20-byte
        // payload is never routable.
        let end = if payload == GITLAB_CLASSIC_LEN && !input.get(after).is_some_and(|&b| is_word(b)) {
            Some(after)
        } else if input.get(after) == Some(&b'.') && (GITLAB_PAYLOAD_MIN..=GITLAB_PAYLOAD_MAX).contains(&payload) {
            Self::routable_end(input, after)
        } else {
            None
        };
        (end, end.unwrap_or(at))
    }

    /// The end of a routable suffix whose first dot is at `dot`, or `None` when the suffix is neither
    /// `.<2 lower-alnum>.<9 lower-alnum>` nor `.<9 lower-alnum>` followed by a non-word byte.
    fn routable_end(input: &[u8], dot: usize) -> Option<usize> {
        let version = dot.saturating_add(1);
        let versioned = lower_alnum_run(input, version, 3) == 2 && input.get(version.saturating_add(2)) == Some(&b'.');
        let suffix_start = if versioned { version.saturating_add(3) } else { version };
        if lower_alnum_run(input, suffix_start, GITLAB_SUFFIX_LEN.saturating_add(1)) != GITLAB_SUFFIX_LEN {
            return None;
        }
        let end = suffix_start.saturating_add(GITLAB_SUFFIX_LEN);
        (!input.get(end).is_some_and(|&b| is_word(b))).then_some(end)
    }
}

impl Detector for GitlabPat {
    fn kind(&self) -> Kind {
        Kind::of::<Self>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        push_keys(input, Special::GitlabPat.index(formats().len()), hits);
    }
}

/// Every provider-key detector, one per line of `formats!`, then the JWT, private key block and
/// routable GitLab PAT ones.
pub(crate) fn detectors() -> Vec<Box<dyn Detector>> {
    let mut all: Vec<Box<dyn Detector>> =
        formats().into_iter().enumerate().map(|(index, f)| Box::new(Fixed { kind: f.kind, index }) as Box<dyn Detector>).collect();
    all.push(Box::new(Jwt));
    all.push(Box::new(PrivateKeyBlock));
    all.push(Box::new(GitlabPat));
    all
}

#[cfg(test)]
pub(crate) mod reference;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Scanner;

    /// A body of `len` bytes of `class`, made of every byte of the class in a fixed order, so it
    /// has the shape of a key and is no real one. (No example is spelled out in the source: the
    /// prefix and the body only meet at run time, so secret scanners have nothing to flag.)
    fn body(class: Class, len: usize) -> String {
        let alphabet = class.alphabet();
        (0..len)
            .map(|i| {
                let at = i.saturating_mul(7).saturating_add(3).checked_rem(alphabet.len()).unwrap_or(0);
                // Never end or start on a separator: a key's last byte is a letter or digit.
                let byte = alphabet.get(at).copied().unwrap_or(b'a');
                char::from(if (i == 0 || i.saturating_add(1) == len) && !is_word(byte) { b'x' } else { byte })
            })
            .collect()
    }

    fn example(format: &Format, prefix: &[u8], len: usize) -> String {
        format!("{}{}", String::from_utf8_lossy(prefix), body(format.class, len))
    }

    /// A body of `len` bytes of `class` that does not look random: the first four bytes of the class
    /// over and over. The tests scan with every detector, and the entropy detector rightly flags a
    /// random body wherever it is (a key one byte off its format, a JWT missing a part); where a test
    /// is about what a format detector does not match, or counts its hits, its body is this one.
    fn quiet_body(class: Class, len: usize) -> String {
        class.alphabet().iter().take(4).cycle().take(len).map(|&b| char::from(b)).collect()
    }

    fn quiet_example(format: &Format, prefix: &[u8], len: usize) -> String {
        format!("{}{}", String::from_utf8_lossy(prefix), quiet_body(format.class, len))
    }

    fn scan(text: &str) -> (String, Vec<&'static str>) {
        let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
        let kinds = scan.report.findings().iter().map(|f| f.kind().name()).collect();
        (crate::report::without_digests(&scan.redacted), kinds)
    }

    #[test]
    fn at_least_thirty_formats_each_with_its_own_kind() {
        let all = formats();
        let mut names: Vec<_> = all.iter().map(|f| f.kind.name()).collect();
        names.push(Jwt::NAME);
        names.push(PrivateKeyBlock::NAME);
        assert!(names.len() >= 30, "{} formats", names.len());
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "a kind name is used twice");
    }

    #[test]
    fn every_format_redacts_a_key_of_its_shape_at_the_shortest_and_the_longest_body() {
        for format in formats() {
            for prefix in format.prefixes {
                for len in [format.body.start, format.body.end.saturating_sub(1)] {
                    let key = example(&format, prefix, len);
                    let (redacted, kinds) = scan(&format!("token = {key}\n"));
                    let want = format!("token = [ERK:{}]\n", format.kind.name());
                    assert_eq!(redacted, want, "{} with body {len}", format.kind);
                    assert_eq!(kinds, [format.kind.name()], "{}", format.kind);
                    assert!(!redacted.contains(&key));
                }
            }
        }
    }

    #[test]
    fn a_key_in_quotes_a_url_or_a_header_is_redacted_around_its_neighbors() {
        let format = formats().into_iter().find(|f| f.kind.name() == "github-pat").expect("github-pat");
        let key = example(&format, b"ghp_", 36);
        for (before, after) in [("\"", "\""), ("Authorization: token ", ""), ("https://x:", "@github.com/a.git"), ("GH=", ";")] {
            let (redacted, kinds) = scan(&format!("{before}{key}{after}"));
            assert_eq!(redacted, format!("{before}[ERK:github-pat]{after}"));
            assert_eq!(kinds.len(), 1);
        }
    }

    #[test]
    fn a_body_too_short_or_too_long_is_no_hit() {
        for format in formats() {
            let prefix = format.prefixes.first().copied().unwrap_or_default();
            let short = quiet_example(&format, prefix, format.body.start.saturating_sub(1));
            // A letter (or digit) after the longest body: the run is one byte too long.
            let long = format!("{}{}", quiet_example(&format, prefix, format.body.end.saturating_sub(1)), 'a');
            for text in [short, long] {
                let (redacted, kinds) = scan(&format!("x {text} y"));
                assert!(kinds.is_empty(), "{}: {text:?} was a hit", format.kind);
                assert_eq!(redacted, format!("x {text} y"));
            }
        }
    }

    #[test]
    fn a_prefix_in_the_middle_of_a_word_is_no_hit() {
        for format in formats() {
            let prefix = format.prefixes.first().copied().unwrap_or_default();
            let key = quiet_example(&format, prefix, format.body.start);
            let text = format!("word{key} and _{key}");
            let (_, kinds) = scan(&text);
            assert!(kinds.is_empty(), "{}: {text:?}", format.kind);
        }
    }

    fn format(name: &str) -> Format {
        formats().into_iter().find(|f| f.kind.name() == name).expect("a format of that name")
    }

    /// With the format detectors only: the entropy detector reads a random key glued to a word too,
    /// and its finding of the whole word would hide which keys a format found.
    fn scan_formats(text: &str) -> (String, Vec<&'static str>) {
        let scan = Scanner::new(detectors()).scan(text.as_bytes()).expect("scans");
        let kinds = scan.report.findings().iter().map(|f| f.kind().name()).collect();
        (crate::report::without_digests(&scan.redacted), kinds)
    }

    #[test]
    fn issue_109_keys_glued_to_each_other_are_each_found() {
        let pat = format("github-pat");
        let (a, b) = (example(&pat, b"ghp_", 36), format!("ghp_{}", body(Class::Alnum, 36).chars().rev().collect::<String>()));
        let npm = example(&format("npm-token"), b"npm_", 36);
        let shop = example(&format("shopify-token"), b"shpat_", 32);
        let lin = example(&format("linear-api-key"), b"lin_api_", 40);
        for (text, want, kinds) in [
            (format!("{a}{b}"), "[ERK:github-pat][ERK:github-pat]".to_owned(), vec!["github-pat", "github-pat"]),
            (format!("{a}{a}{a}"), "[ERK:github-pat]".repeat(3), vec!["github-pat"; 3]),
            (format!("x {a}{npm} y"), "x [ERK:github-pat][ERK:npm-token] y".to_owned(), vec!["github-pat", "npm-token"]),
            (format!("{shop}{shop}"), "[ERK:shopify-token][ERK:shopify-token]".to_owned(), vec!["shopify-token"; 2]),
            (format!("{shop}{a}"), "[ERK:shopify-token][ERK:github-pat]".to_owned(), vec!["shopify-token", "github-pat"]),
            (format!("{lin}{a}\n"), "[ERK:linear-api-key][ERK:github-pat]\n".to_owned(), vec!["linear-api-key", "github-pat"]),
        ] {
            let (redacted, found) = scan_formats(&text);
            assert_eq!(redacted, want, "{text:?}");
            assert_eq!(found, kinds, "{text:?}");
        }
    }

    #[test]
    fn issue_109_a_key_after_word_bytes_is_found_when_its_prefix_is_distinctive() {
        let pat = example(&format("github-pat"), b"ghp_", 36);
        let dop = example(&format("digitalocean-token"), b"dop_v1_", 64);
        let glptt = example(&format("gitlab-trigger-token"), b"glptt-", 40);
        for (before, key, kind) in [
            ("x", &pat, "github-pat"),
            ("token", &pat, "github-pat"),
            ("_", &pat, "github-pat"),
            ("9", &dop, "digitalocean-token"),
            ("ab", &glptt, "gitlab-trigger-token"),
        ] {
            let (redacted, kinds) = scan_formats(&format!("{before}{key} y"));
            assert_eq!(redacted, format!("{before}[ERK:{kind}] y"));
            assert_eq!(kinds, [kind]);
        }
        // A prefix inside a run of its own class: `abc` then `ghp_` is a run `abcghp` too short for a key.
        let (redacted, kinds) = scan_formats(&format!("ghp_abc{pat}"));
        assert_eq!((redacted.as_str(), kinds.as_slice()), ("ghp_abc[ERK:github-pat]", ["github-pat"].as_slice()));
    }

    #[test]
    fn issue_109_neighbors_stay_no_hit() {
        let pat = format("github-pat");
        let quiet = quiet_example(&pat, b"ghp_", 36);
        for text in [
            // A word before a key whose body has no digit (an identifier, not a key).
            format!("x{quiet} y"),
            // Prefixes that are short or all letters and digits keep the word rule.
            format!("x{} y", example(&format("huggingface-token"), b"hf_", 34)),
            format!("x{} y", example(&format("mailgun-api-key"), b"key-", 32)),
            format!("monkey-{} y", body(Class::Hex, 32)),
            format!("x{} y", example(&format("aws-access-key-id"), b"AKIA", 16)),
            format!("x{} y", example(&format("openai-api-key"), b"sk-", 48)),
            // A body length a range allows (no exact length to cut at) after a word.
            format!("task{} y", example(&format("stripe-secret-key"), b"sk_live_", 30)),
            // A full body glued to text that starts no key is still one run too long.
            format!("{}abc y", example(&pat, b"ghp_", 36)),
            format!("{}hf_{} y", example(&pat, b"ghp_", 36), body(Class::Alnum, 34)),
        ] {
            let (redacted, kinds) = scan_formats(&text);
            assert!(kinds.is_empty(), "{text:?}: {redacted:?} {kinds:?}");
        }
    }

    #[test]
    fn ordinary_text_is_no_hit() {
        for text in [
            "",
            "the quick brown fox jumps over the lazy dog",
            "see https://github.com/tinkworks/erk/pull/3 and https://hooks.slack.com/services/",
            "ghp_ is the prefix of a GitHub token; sk-ant- and AKIA too",
            "key-value pairs; skip; SKIP_TESTS=1; hf_model; npm_config_cache=/tmp; dapi_version",
            "commit 0123456789abcdef0123456789abcdef01234567 and sha256 of 64 hex digits",
            "eyJ is the start of base64 for {\" and a.b.c is a dotted name",
            "-----BEGIN PRIVATE KEY----- appears in the docs",
        ] {
            let (redacted, kinds) = scan(text);
            assert!(kinds.is_empty(), "{text:?} was a hit");
            assert_eq!(redacted, text);
        }
    }

    #[test]
    fn one_key_twice_is_two_findings_with_one_placeholder() {
        let format = formats().into_iter().find(|f| f.kind.name() == "npm-token").expect("npm-token");
        let a = example(&format, b"npm_", 36);
        let scan = Scanner::default().scan(format!("{a} {a}").as_bytes()).expect("scans");
        let placeholders: Vec<_> = scan.report.findings().iter().map(|f| f.placeholder().as_str()).collect();
        assert_eq!(placeholders.len(), 2);
        assert_eq!(placeholders[0], placeholders[1]);
        assert_eq!(crate::report::without_digests(&scan.redacted), "[ERK:npm-token] [ERK:npm-token]");
    }

    fn jwt(header: usize, payload: usize, signature: usize) -> String {
        format!("eyJ{}.eyJ{}.{}", body(Class::UrlSafe, header), body(Class::UrlSafe, payload), body(Class::UrlSafe, signature))
    }

    fn quiet_jwt(header: usize, payload: usize, signature: usize) -> String {
        let part = |len| quiet_body(Class::UrlSafe, len);
        format!("eyJ{}.eyJ{}.{}", part(header), part(payload), part(signature))
    }

    #[test]
    fn a_jwt_is_redacted() {
        let token = jwt(20, 40, 43);
        let (redacted, kinds) = scan(&format!("Authorization: Bearer {token}\n"));
        assert_eq!(redacted, "Authorization: Bearer [ERK:jwt]\n");
        assert_eq!(kinds, ["jwt"]);
    }

    #[test]
    fn a_jwt_missing_a_part_or_with_a_short_part_is_no_hit() {
        for text in [
            format!("eyJ{}.eyJ{}", quiet_body(Class::UrlSafe, 20), quiet_body(Class::UrlSafe, 40)),
            quiet_jwt(20, 40, 5),
            quiet_jwt(2, 40, 43),
            format!("eyJ{}.{}.{}", quiet_body(Class::UrlSafe, 20), quiet_body(Class::UrlSafe, 43), quiet_body(Class::UrlSafe, 43)),
            format!("x{}", quiet_jwt(20, 40, 43)),
        ] {
            let (_, kinds) = scan(&text);
            assert!(kinds.is_empty(), "{text:?}");
        }
    }

    #[test]
    fn a_jwt_part_over_the_limit_is_no_hit_and_scanning_stays_linear() {
        let (_, kinds) = scan(&quiet_jwt(JWT_PART_LIMIT, 40, 43));
        assert_eq!(kinds.len(), 0);
        let (_, kinds) = scan(&"eyJ".repeat(20_000));
        assert_eq!(kinds.len(), 0);
    }

    fn pem(label: &str, lines: usize, footer: bool) -> String {
        let mut text = format!("-----BEGIN {label}-----\n");
        for _ in 0..lines {
            text.push_str(&body(Class::Alnum, 64));
            text.push('\n');
        }
        if footer {
            text.push_str(&format!("-----END {label}-----\n"));
        }
        text
    }

    #[test]
    fn a_private_key_block_is_redacted_whole_for_each_kind_of_key() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY"]
        {
            let (redacted, kinds) = scan(&format!("before\n{}after\n", pem(label, 3, true)));
            assert_eq!(redacted, "before\n[ERK:private-key-block]\nafter\n", "{label}");
            assert_eq!(kinds, ["private-key-block"]);
        }
    }

    #[test]
    fn a_private_key_cut_off_before_its_end_line_is_redacted_to_the_end_of_its_body() {
        let (redacted, kinds) = scan(&format!("k:\n{}", pem("RSA PRIVATE KEY", 2, false)));
        assert_eq!(redacted, "k:\n[ERK:private-key-block]");
        assert_eq!(kinds.len(), 1);
    }

    #[test]
    fn a_pem_header_without_a_body_or_of_a_public_key_or_certificate_is_no_hit() {
        for text in [
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n".to_owned(),
            "-----BEGIN RSA PRIVATE KEY-----\n\nsee the docs".to_owned(),
            pem("PUBLIC KEY", 3, true),
            pem("CERTIFICATE", 3, true),
        ] {
            let (_, kinds) = scan(&text);
            assert!(kinds.is_empty(), "{text:?}");
        }
        // A label this detector does not read is no `private-key-block`, but its random body is still
        // flagged, line by line, by the entropy detector.
        let (redacted, kinds) = scan(&pem("lowercase private key", 3, true));
        assert_eq!(kinds, ["high-entropy"; 3]);
        assert!(!redacted.contains(&body(Class::Alnum, 64)));
    }

    #[test]
    fn repeated_private_key_headers_scan_in_linear_time() {
        let text = "-----BEGIN PRIVATE KEY-----\n".repeat(20_000);
        let _ = scan(&text);
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic scan takes minutes here, a linear one milliseconds")]
    fn a_large_input_of_only_a_later_prefix_scans_in_linear_time() {
        // The first prefix never occurs, so a per-hit search for it would rescan the rest each time.
        let size = 1 << 20;
        let started = std::time::Instant::now();
        for (prefix, kind) in [("ASIA ", "aws-access-key-id"), ("shpss_ ", "shopify-token")] {
            let text = prefix.repeat(size / prefix.len());
            let (redacted, kinds) = scan(&text);
            assert!(kinds.is_empty(), "{kind}");
            assert_eq!(redacted, text);
        }
        // The quadratic scan took over a minute here; linear takes milliseconds.
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn keys_of_a_later_prefix_are_still_found_among_many_misses() {
        let format = formats().into_iter().find(|f| f.kind.name() == "aws-access-key-id").expect("aws");
        let key = example(&format, b"ASIA", 16);
        let (redacted, kinds) = scan(&format!("{}{key} {key}", "ASIA ".repeat(1000)));
        assert_eq!(kinds.len(), 2);
        assert!(!redacted.contains(&key));
    }

    #[test]
    fn a_format_detector_stops_only_after_the_hit_limit_is_exceeded() {
        let format = formats().into_iter().find(|f| f.kind.name() == "github-pat").expect("github-pat");
        let key = quiet_example(&format, b"ghp_", 36);
        let text = format!("{key} {key}");
        let at = |max_hits| Scanner::default().with_limits(crate::Limits { max_hits, ..crate::Limits::default() }).scan(text.as_bytes());
        assert_eq!(at(1).map(|s| s.redacted), Err(crate::ScanError::TooManyHits { limit: 1 }));
        assert!(at(2).is_ok());
    }

    #[test]
    fn a_key_the_entropy_detector_also_finds_takes_one_hit_slot() {
        // A random body: the entropy detector flags the key too, inside the format's hit.
        let format = formats().into_iter().find(|f| f.kind.name() == "github-pat").expect("github-pat");
        let key = example(&format, b"ghp_", 36);
        let entropy = Scanner::new(crate::entropy::detectors()).scan(key.as_bytes()).expect("scans");
        assert_eq!(entropy.report.findings().len(), 1, "the entropy detector flags the key");
        let at = |text: &str, max_hits| {
            Scanner::default()
                .with_limits(crate::Limits { max_hits, ..crate::Limits::default() })
                .scan(text.as_bytes())
                .map(|s| s.report.findings().iter().map(|f| f.kind().name()).collect::<Vec<_>>())
        };
        assert_eq!(at(&format!("token {key}\n"), 1), Ok(vec!["github-pat"]));
        let two = format!("{key} {key}");
        assert_eq!(at(&two, 1), Err(crate::ScanError::TooManyHits { limit: 1 }));
        assert_eq!(at(&two, 2), Ok(vec!["github-pat", "github-pat"]));
    }

    #[test]
    fn a_jwt_or_private_key_after_the_limit_is_used_up_fails_the_scan() {
        let key = pem("PRIVATE KEY", 3, true);
        let token = quiet_jwt(20, 40, 43);
        for (text, kind) in [(format!("{token} {token}"), "jwt"), (format!("{key}\n{key}"), "private-key-block")] {
            let at =
                |max_hits| Scanner::default().with_limits(crate::Limits { max_hits, ..crate::Limits::default() }).scan(text.as_bytes());
            assert_eq!(at(1).map(|s| s.redacted), Err(crate::ScanError::TooManyHits { limit: 1 }), "{kind}");
            assert!(at(2).is_ok(), "{kind}");
        }
        // The limit is used up by an earlier detector before PrivateKeyBlock runs.
        let text = format!("{} {key}", quiet_example(&formats().into_iter().next().expect("a format"), b"AGE-SECRET-KEY-1", 58));
        let at = |max_hits| Scanner::default().with_limits(crate::Limits { max_hits, ..crate::Limits::default() }).scan(text.as_bytes());
        assert_eq!(at(1).map(|s| s.redacted), Err(crate::ScanError::TooManyHits { limit: 1 }));
        assert!(at(2).is_ok());
    }

    fn quiet_gitlab_payload(len: usize) -> String {
        quiet_body(Class::UrlSafe, len)
    }

    fn gitlab_routable(payload_len: usize, suffix: &str) -> String {
        format!("glpat-{}{suffix}", quiet_gitlab_payload(payload_len))
    }

    #[test]
    fn a_routable_gitlab_pat_is_redacted_whole() {
        for (payload_len, suffix) in
            [(27, ".01.ab1234567"), (38, ".01.ab1234567"), (27, ".ab1234567"), (300, ".01.ab1234567"), (300, ".ab1234567")]
        {
            let token = gitlab_routable(payload_len, suffix);
            let text = format!("token = {token}\n");
            let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
            let findings = scan.report.findings();
            assert_eq!(findings.len(), 1, "payload {payload_len} suffix {suffix}");
            assert_eq!(findings[0].kind().name(), "gitlab-pat");
            assert_eq!(findings[0].range(), 8..8 + token.len(), "payload {payload_len} suffix {suffix}");
            let redacted = crate::report::without_digests(&scan.redacted);
            assert_eq!(redacted, "token = [ERK:gitlab-pat]\n");
            assert!(!redacted.contains(&token));
        }
    }

    #[test]
    fn a_malformed_or_wrong_length_gitlab_pat_is_no_hit() {
        for (name, text) in [
            ("payload 26 versioned", gitlab_routable(26, ".01.ab1234567")),
            ("payload 26 unversioned", gitlab_routable(26, ".ab1234567")),
            ("payload 301 versioned", gitlab_routable(301, ".01.ab1234567")),
            ("payload 301 unversioned", gitlab_routable(301, ".ab1234567")),
            ("uppercase version", gitlab_routable(27, ".A1.ab1234567")),
            ("uppercase length holder", gitlab_routable(27, ".01.Ab1234567")),
            ("uppercase unversioned", gitlab_routable(27, ".Ab1234567")),
            ("uppercase crc", gitlab_routable(27, ".01.ab123456A")),
            ("suffix 8 unversioned", gitlab_routable(27, ".ab12345")),
            ("suffix 10 unversioned", gitlab_routable(27, ".ab12345678")),
            ("suffix 8 versioned", gitlab_routable(27, ".01.ab12345")),
            ("suffix 10 versioned", gitlab_routable(27, ".01.ab12345678")),
            ("second dot then 8", gitlab_routable(27, ".ab.cdefgh")),
            ("trailing letter", format!("{}a", gitlab_routable(27, ".01.ab1234567"))),
            ("trailing uppercase", format!("{}Z", gitlab_routable(27, ".ab1234567"))),
            ("trailing digit", format!("{}7", gitlab_routable(27, ".01.ab1234567"))),
            ("trailing underscore", format!("{}_", gitlab_routable(27, ".01.ab1234567"))),
        ] {
            let wrapped = format!("x {text} y");
            let (redacted, kinds) = scan(&wrapped);
            assert!(kinds.is_empty(), "{name}: {text:?} was a hit: {kinds:?}");
            assert_eq!(redacted, wrapped, "{name}");
        }
    }

    #[test]
    fn a_gitlab_payload_with_no_dots_is_no_format_hit() {
        let text = format!("glpat-{}", quiet_gitlab_payload(27));
        let mut hits = Hits::new(16);
        GitlabPat.detect(text.as_bytes(), &mut hits);
        assert!(hits.into_ranges().is_empty(), "{text:?} was a format hit");
        let (redacted, kinds) = scan(&format!("x {text} y"));
        assert!(kinds.is_empty(), "{text:?} was a hit");
        assert_eq!(redacted, format!("x {text} y"));
    }

    #[test]
    fn a_classic_gitlab_pat_is_still_one_hit_covering_the_classic_shape() {
        let token = format!("glpat-{}", quiet_gitlab_payload(20));
        let text = format!("token = {token}\n");
        let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
        let findings = scan.report.findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind().name(), "gitlab-pat");
        assert_eq!(findings[0].range(), 8..8 + token.len());
        assert_eq!(crate::report::without_digests(&scan.redacted), "token = [ERK:gitlab-pat]\n");
    }

    #[test]
    fn a_classic_gitlab_pat_before_a_dot_stays_a_classic_hit() {
        let routable = gitlab_routable(27, ".01.ab1234567");
        let (redacted, kinds) = scan(&format!("{routable}."));
        assert_eq!(redacted, "[ERK:gitlab-pat].");
        assert_eq!(kinds, ["gitlab-pat"]);

        let classic = format!("glpat-{}", quiet_gitlab_payload(20));
        for suffix in [".", ".ab.cdefghi", ".01.ab1234567"] {
            let text = format!("{classic}{suffix}");
            let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
            let findings = scan.report.findings();
            assert_eq!(findings.len(), 1, "{suffix:?}");
            assert_eq!(findings[0].kind().name(), "gitlab-pat");
            assert_eq!(findings[0].range(), 0..classic.len(), "{suffix:?}");
            assert_eq!(crate::report::without_digests(&scan.redacted), format!("[ERK:gitlab-pat]{suffix}"));
        }
    }

    #[test]
    fn a_gitlab_pat_inside_a_word_is_no_hit() {
        let routable = gitlab_routable(27, ".01.ab1234567");
        let classic = format!("glpat-{}", quiet_gitlab_payload(20));
        for token in [&routable, &classic] {
            let (redacted, kinds) = scan(&format!("x{token} _{token}"));
            assert!(kinds.is_empty(), "{token:?} was a hit");
            assert_eq!(redacted, format!("x{token} _{token}"));
        }
    }

    /// `len` bytes of `class` that can stand in a placeholder's kind (`a`-`z`, `0`-`9`, `-`), from a
    /// xorshift64 seeded with `seed`, first and last a letter or digit: made at run time, so the
    /// source holds no key.
    fn placeholder_body(class: Class, len: usize, seed: u64) -> String {
        let alphabet: Vec<u8> =
            class.alphabet().iter().copied().filter(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-').collect();
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
        (0..len)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let at = usize::try_from(x.checked_rem(alphabet.len() as u64).unwrap_or(0)).unwrap_or(0);
                let byte = alphabet.get(at).copied().unwrap_or(b'a');
                char::from(if (i == 0 || i.saturating_add(1) == len) && byte == b'-' { b'0' } else { byte })
            })
            .collect()
    }

    fn format_named(name: &str) -> Format {
        formats().into_iter().find(|f| f.kind.name() == name).unwrap_or_else(|| panic!("no format {name}"))
    }

    /// A key of `name`'s shape at its shortest body, made only of bytes a placeholder's kind holds.
    fn placeholder_key(name: &str, prefix: &[u8], seed: u64) -> String {
        let format = format_named(name);
        format!("{}{}", String::from_utf8_lossy(prefix), placeholder_body(format.class, format.body.start, seed))
    }

    /// Regressions from the review of #111: the scanner did not write these placeholders, and the key
    /// inside each one is redacted as it is anywhere else.
    #[test]
    fn a_key_inside_a_placeholder_the_scanner_did_not_write_is_redacted() {
        let slack = |prefix: &str| format!("{prefix}1234567890-1234567890-{}", placeholder_body(Class::Alnum, 24, 9));
        let cases = [
            ("mailgun-api-key", placeholder_key("mailgun-api-key", b"key-", 1), "x [ERK:KEY] y"),
            ("mailgun-api-key", placeholder_key("mailgun-api-key", b"key-", 2), "x [ERK:KEY:0123abcd] y"),
            ("pulumi-token", placeholder_key("pulumi-token", b"pul-", 3), "x [ERK:KEY] y"),
            ("pulumi-token", placeholder_key("pulumi-token", b"pul-", 4), "PULUMI_ACCESS_TOKEN=[ERK:KEY]"),
            ("gitlab-trigger-token", placeholder_key("gitlab-trigger-token", b"glptt-", 5), "x [ERK:KEY] y"),
            ("slack-bot-token", slack("xoxb-"), "x [ERK:KEY] y"),
            ("slack-user-token", slack("xoxp-"), "x [ERK:KEY:0123abcd] y"),
            ("slack-app-token", slack("xapp-"), "x [ERK:KEY] y"),
            ("openai-api-key", placeholder_key("openai-api-key", b"sk-", 6), "x [ERK:KEY] y"),
            ("databricks-token", placeholder_key("databricks-token", b"dapi", 7), "x [ERK:KEY] y"),
        ];
        let mut wrong = Vec::new();
        for (name, key, shape) in cases {
            let text = shape.replace("KEY", &key);
            let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
            let redacted = String::from_utf8_lossy(&scan.redacted).into_owned();
            let again = Scanner::default().scan(&scan.redacted).expect("scans");
            if redacted.contains(&key) || scan.report.is_empty() || !again.report.is_empty() {
                wrong.push(format!("{name}: {text:?} -> {redacted:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    mod props {
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        use super::*;

        /// The shared walk gives every detector the keys it finds on its own, in the same order, and
        /// overflows at the same push: over runs of prefixes, bodies of about the right length and
        /// separators, which glue keys together, cut them short and put a prefix inside a body.
        #[test]
        fn one_walk_finds_what_each_detector_finds_alone() {
            let all = formats();
            let mut starts: Vec<&[u8]> = all.iter().flat_map(|f| f.prefixes.iter().copied()).collect();
            starts.extend([JWT_START, b".eyJ", BEGIN, b"-----BEGIN PRIVATE KEY-----\n", b"\n-----END PRIVATE KEY-----", GITLAB_PREFIX]);
            let lengths: Vec<usize> = all.iter().flat_map(|f| [f.body.start, f.max_body()]).chain([1, 2, 9, 20, 27, 300]).collect();
            let classes = [Class::Alnum, Class::Hex, Class::UpperAlnum, Class::UrlSafe, Class::UrlSafeDot];
            let separators: [&[u8]; 8] = [b"", b" ", b"\n", b".", b"_", b"-", b"x", b"\xc3\xa9"];
            let last = |len: usize| len.saturating_sub(1);
            let piece = gens::tuple((
                gens::usize_range(0..=last(starts.len())),
                gens::usize_range(0..=last(lengths.len())),
                gens::usize_range(0..=5),
                gens::usize_range(0..=last(classes.len())),
                gens::usize_range(0..=last(separators.len())),
            ));
            let (shared, alone) = (detectors(), reference::detectors());
            assert_eq!(shared.len(), alone.len());
            property(gens::vec(piece, 0..=12), |cx, pieces: Vec<(usize, usize, usize, usize, usize)>| {
                let mut input = Vec::new();
                for (start, len, off, class, separator) in pieces {
                    input.extend_from_slice(starts[start]);
                    // Mostly a length some format wants; else none, or one byte off.
                    let len = match off {
                        0 => 0,
                        1 => lengths[len].saturating_sub(1),
                        2 => lengths[len].saturating_add(1),
                        _ => lengths[len],
                    };
                    input.extend_from_slice(body(classes[class], len).as_bytes());
                    input.extend_from_slice(separators[separator]);
                }
                for room in [0, 1, usize::MAX] {
                    let pass = std::sync::Arc::new(crate::detect::Pass::default());
                    for (one, other) in shared.iter().zip(&alone) {
                        let mut got = Hits::new(room).in_pass(pass.clone());
                        one.detect(&input, &mut got);
                        let mut want = Hits::new(room);
                        other.detect(&input, &mut want);
                        prop_assert_eq!(one.kind(), other.kind());
                        prop_assert_eq!(got.overflowed(), want.overflowed(), "{}", one.kind());
                        let want = want.into_ranges();
                        if !want.is_empty() {
                            cx.collect("a key");
                        }
                        prop_assert_eq!(got.into_ranges(), want, "{}", one.kind());
                    }
                }
            })
            .cover("a key", 20.0)
            .check();
        }

        /// A key of every format, with a body made only of bytes a placeholder's kind holds (so it
        /// fits in one) or of any byte of its class, inside a placeholder the scanner did not write:
        /// with or without a digest, with a kind before it, after a variable name. It is redacted,
        /// and a second scan finds nothing.
        #[test]
        fn a_key_of_any_format_inside_a_fake_placeholder_is_redacted() {
            let all = formats();
            let count = all.len();
            let scanner = Scanner::default();
            let cases = gens::tuple((
                gens::usize_range(0..=count),
                gens::usize_range(0..=3),
                gens::usize_range(0..=1000),
                gens::u64_range(1..=u64::MAX),
                gens::usize_range(0..=4),
                gens::bool(),
            ));
            property(cases, |cx, (which, prefix, len, seed, shape, fits): (usize, usize, usize, u64, usize, bool)| {
                let key = if let Some(format) = all.get(which) {
                    let prefix = format.prefixes[prefix % format.prefixes.len()];
                    let span = format.body.end.saturating_sub(format.body.start).max(1);
                    let len = format.body.start.saturating_add(len % span);
                    let body = if fits { placeholder_body(format.class, len, seed) } else { body(format.class, len) };
                    format!("{}{body}", String::from_utf8_lossy(prefix))
                } else {
                    // The classic GitLab PAT, a detector of its own.
                    format!("glpat-{}", placeholder_body(Class::UrlSafe, 20, seed))
                };
                let text = match shape {
                    0 => format!("a [ERK:{key}] b"),
                    1 => format!("a [ERK:{key}:0123abcd] b"),
                    2 => format!("a [ERK:x-{key}] b"),
                    3 => format!("TOKEN=[ERK:{key}]\n"),
                    _ => format!("[ERK:{key}]"),
                };
                if crate::report::placeholder_len(&text.as_bytes()[text.find("[ERK:").unwrap_or(0)..]).is_some() {
                    cx.collect("placeholder-shaped");
                }
                let once = scanner.scan(text.as_bytes()).expect("scans");
                let redacted = String::from_utf8_lossy(&once.redacted);
                prop_assert!(!redacted.contains(&key), "{text:?} -> {redacted:?}");
                let twice = scanner.scan(&once.redacted).expect("scans");
                prop_assert!(twice.report.is_empty(), "{text:?} -> {redacted:?} -> a new finding");
                prop_assert_eq!(&twice.redacted, &once.redacted);
            })
            .cover("placeholder-shaped", 15.0)
            .check();
        }
    }

    #[test]
    fn the_readme_lists_every_format_with_its_kind_and_prefix() {
        let readme = include_str!("../README.md");
        let rows: Vec<&str> = readme.lines().filter(|l| l.starts_with("| `")).collect();
        let mut kinds = 0usize;
        for format in formats() {
            let row = rows
                .iter()
                .find(|r| r.starts_with(&format!("| `{}` |", format.kind.name())))
                .unwrap_or_else(|| panic!("README has no row for {}", format.kind));
            for prefix in format.prefixes {
                assert!(row.contains(&*String::from_utf8_lossy(prefix)), "{} row lacks {prefix:?}", format.kind);
            }
            kinds = kinds.saturating_add(1);
        }
        for name in [Jwt::NAME, PrivateKeyBlock::NAME, GitlabPat::NAME] {
            assert!(rows.iter().any(|r| r.starts_with(&format!("| `{name}` |"))), "README has no row for {name}");
            kinds = kinds.saturating_add(1);
        }
        assert_eq!(rows.len(), kinds, "README has a row for a format that does not exist");
    }
}

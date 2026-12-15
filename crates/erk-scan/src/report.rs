//! The report: what was found and where, never the secret.

use std::fmt;
use std::ops::Range;

use crate::digest::{DIGEST_LEN, Digest};

/// The name of a family of secrets, such as `github-token` or `password-field`.
///
/// Names use `a`-`z`, `0`-`9` and `-`, which keeps placeholders parseable.
///
/// A `Kind` is made only by [`Kind::of`], from a type that implements [`KindName`]. The name is an
/// associated `const`: a `const` initializer runs at compile time, with no access to the input,
/// to a variable or to an allocation, so a `String` made at run time cannot become a name. (That
/// is why `Kind` has no `new(&'static str)`: `Box::leak` would turn any string into one.) Nothing
/// in a [`Report`], a placeholder or an error can therefore carry a byte of the input; a placeholder
/// adds only a keyed digest of the secret, which reveals nothing of it ([`Placeholder`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kind(&'static str);

/// The compile-time name of a [`Kind`]. Implement it on a unit type, one per kind:
///
/// ```text
/// struct GithubToken;
/// impl KindName for GithubToken {
///     const NAME: &'static str = "github-token";
/// }
/// let kind = Kind::of::<GithubToken>();
/// ```
pub trait KindName {
    /// `a`-`z`, `0`-`9` and `-`, not empty; anything else fails the build where [`Kind::of`] is used.
    const NAME: &'static str;
}

const fn check_name(name: &str) {
    let bytes = name.as_bytes();
    assert!(!bytes.is_empty(), "a kind needs a name");
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        assert!(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-', "a kind name is a-z, 0-9 and -");
        i = match i.checked_add(1) {
            Some(next) => next,
            None => break,
        };
    }
}

impl Kind {
    /// The kind named by `K`. A bad name is a compile error, not a panic at run time.
    pub const fn of<K: KindName>() -> Self {
        const { check_name(K::NAME) };
        Self(K::NAME)
    }

    pub const fn name(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// The text that replaces a secret in the output, such as `[ERK:github-pat:3f9a0c21]`: the
/// finding's [`Kind`], then a digest of the secret (eight hex digits) under a key that lives as long
/// as the [`Scanner`](crate::Scanner). The same secret gets the same placeholder in every scan of one
/// scanner, and different secrets almost never share one. Without the scanner's key the digest
/// reveals neither the secret's bytes nor its length, and every placeholder of a kind is as long as
/// every other. Within one scanner it links equal secrets and lets anyone who can scan text with it
/// confirm a guess, so do not share a long-lived scanner across users.
///
/// Only this crate makes one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Placeholder(String);

impl Placeholder {
    pub(crate) fn new(kind: Kind, digest: Digest) -> Self {
        Self(format!("[ERK:{kind}:{digest}]"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Placeholder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The longest kind name a placeholder is read with.
const MAX_KIND: usize = 64;

/// The length of the placeholder that starts `bytes`, if one does: `[ERK:<kind>:<digest>]`, or
/// `[ERK:<kind>]` as erk wrote it before placeholders had a digest. A kind is 1 to 64 bytes of
/// `a`-`z`, `0`-`9` and `-`, a digest exactly [`DIGEST_LEN`] lowercase hex digits. The detectors
/// skip a placeholder, so redacting twice changes nothing.
pub(crate) fn placeholder_len(bytes: &[u8]) -> Option<usize> {
    let rest = bytes.strip_prefix(b"[ERK:")?;
    let kind = rest.iter().take(MAX_KIND.saturating_add(1)).take_while(|&&b| is_kind_byte(b)).count();
    if !(1..=MAX_KIND).contains(&kind) {
        return None;
    }
    let tail = rest.get(kind..)?;
    let suffix = match tail.first()? {
        b']' => 1,
        b':' => {
            let digest = tail.get(1..)?.iter().take(DIGEST_LEN.saturating_add(1)).take_while(|&&b| is_digest_byte(b)).count();
            if digest != DIGEST_LEN || tail.get(DIGEST_LEN.saturating_add(1)) != Some(&b']') {
                return None;
            }
            DIGEST_LEN.saturating_add(2)
        }
        _ => return None,
    };
    Some(b"[ERK:".len().saturating_add(kind).saturating_add(suffix))
}

fn is_kind_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

fn is_digest_byte(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// `bytes` as text with each placeholder's digest dropped (`[ERK:<kind>:<digest>]` becomes
/// `[ERK:<kind>]`), for tests that compare output to a fixed string.
#[cfg(test)]
pub(crate) fn without_digests(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let rest = bytes.get(at..).unwrap_or_default();
        if let Some(len) = placeholder_len(rest) {
            let kind = rest.iter().skip(b"[ERK:".len()).take_while(|&&b| is_kind_byte(b)).count();
            out.extend_from_slice(rest.get(..b"[ERK:".len().saturating_add(kind)).unwrap_or_default());
            out.push(b']');
            at = at.saturating_add(len);
        } else {
            out.push(b);
            at = at.saturating_add(1);
        }
    }
    String::from_utf8(out).expect("utf-8")
}

/// One redacted secret: what it was, where it was in the input, and what replaced it.
///
/// The `label` is the user-chosen label of a known-secret hit (`kind` `known`), and `None` for
/// every other kind. It is user data chosen at enrollment, never bytes read from the input, and
/// it is not part of the placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    kind: Kind,
    range: Range<usize>,
    placeholder: Placeholder,
    label: Option<String>,
}

impl Finding {
    pub(crate) fn new(kind: Kind, range: Range<usize>, digest: Digest, label: Option<String>) -> Self {
        Self { kind, placeholder: Placeholder::new(kind, digest), range, label }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The secret's byte range in the input (not in the redacted output).
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    pub fn placeholder(&self) -> &Placeholder {
        &self.placeholder
    }

    /// The user-chosen label of a known-secret hit, and `None` for every other kind (or a known
    /// hit that was merged into another kind's finding).
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
}

/// Every finding of one scan, in input order, none overlapping.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    findings: Vec<Finding>,
}

impl Report {
    pub(crate) fn new(findings: Vec<Finding>) -> Self {
        Self { findings }
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// True when nothing was found.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_placeholder_is_read_with_or_without_its_digest() {
        for (text, len) in [
            ("[ERK:github-pat:0123abcd]", Some(25)),
            ("[ERK:github-pat:0123abcd] tail", Some(25)),
            ("[ERK:x:00000000]", Some(16)),
            ("[ERK:github-pat]", Some(16)),
            ("[ERK:github-pat:0123abc]", None),
            ("[ERK:github-pat:0123abcde]", None),
            ("[ERK:github-pat:0123ABCD]", None),
            ("[ERK:github-pat:]", None),
            ("[ERK::0123abcd]", None),
            ("[ERK:]", None),
            ("[ERK:Github:0123abcd]", None),
            ("[ERK:a:0123abcd:0123abcd]", None),
            ("[erk:github-pat:0123abcd]", None),
        ] {
            assert_eq!(placeholder_len(text.as_bytes()), len, "{text}");
        }
        let long = format!("[ERK:{}:0123abcd]", "a".repeat(64));
        assert_eq!(placeholder_len(long.as_bytes()), Some(long.len()));
        assert_eq!(placeholder_len(format!("[ERK:{}:0123abcd]", "a".repeat(65)).as_bytes()), None);
    }

    #[test]
    fn every_placeholder_of_a_kind_is_as_long_whatever_the_digest() {
        struct Name;
        impl KindName for Name {
            const NAME: &'static str = "github-pat";
        }
        let kind = Kind::of::<Name>();
        let key = crate::digest::DigestKey::random();
        let short = Placeholder::new(kind, crate::digest::digest(&key, b"x")).as_str().len();
        let long = Placeholder::new(kind, crate::digest::digest(&key, &[b'x'; 4096])).as_str().len();
        assert_eq!(short, long);
        assert_eq!(short, "[ERK:github-pat:]".len() + DIGEST_LEN);
    }

    #[test]
    fn without_digests_drops_only_the_digest() {
        assert_eq!(without_digests(b"a [ERK:x:0123abcd] b [ERK:y] [ERK:z:0123] c"), "a [ERK:x] b [ERK:y] [ERK:z:0123] c");
    }
}

//! The report: what was found and where, never the secret.

use std::fmt;
use std::ops::Range;

/// The name of a family of secrets, such as `github-token` or `password-field`.
///
/// Names use `a`-`z`, `0`-`9` and `-`, which keeps placeholders parseable.
///
/// A `Kind` is made only by [`Kind::of`], from a type that implements [`KindName`]. The name is an
/// associated `const`: a `const` initializer runs at compile time, with no access to the input,
/// to a variable or to an allocation, so a `String` made at run time cannot become a name. (That
/// is why `Kind` has no `new(&'static str)`: `Box::leak` would turn any string into one.) Nothing
/// in a [`Report`], a placeholder or an error can therefore carry a byte of the input.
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

/// The text that replaces a secret in the output, such as `[ERK:github-token]`.
///
/// Only this crate makes one, from the finding's [`Kind`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Placeholder(String);

impl Placeholder {
    pub(crate) fn for_kind(kind: Kind) -> Self {
        Self(format!("[ERK:{kind}]"))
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

/// One redacted secret: what it was, where it was in the input, and what replaced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    kind: Kind,
    range: Range<usize>,
    placeholder: Placeholder,
}

impl Finding {
    pub(crate) fn new(kind: Kind, range: Range<usize>) -> Self {
        Self { kind, placeholder: Placeholder::for_kind(kind), range }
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

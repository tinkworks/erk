//! The report: what was found and where, never the secret.

use std::fmt;
use std::ops::Range;

/// The name of a family of secrets, such as `github-token` or `password-field`.
///
/// Fixed at compile time, so it can never carry bytes of the input. Names use `a`–`z`, `0`–`9` and
/// `-`, which keeps placeholders parseable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kind(&'static str);

impl Kind {
    /// Makes a kind. Call it in a `const` so a bad name fails the build:
    /// `const GITHUB: Kind = Kind::new("github-token");`
    ///
    /// # Panics
    ///
    /// If `name` is empty or has a byte outside `a`–`z`, `0`–`9` and `-`.
    pub const fn new(name: &'static str) -> Self {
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
        Self(name)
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

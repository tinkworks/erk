//! The corpus: positives generated from specs, negatives read from the repository.

use std::fmt;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::rng::Rng;

/// The characters of a secret's body.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Alphabet {
    Alnum,
    Hex,
    UpperAlnum,
    UrlSafe,
}

impl Alphabet {
    fn chars(self) -> &'static [u8] {
        match self {
            Self::Alnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            Self::Hex => b"0123456789abcdef",
            Self::UpperAlnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            Self::UrlSafe => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        }
    }
}

/// One line of `corpus/seed.jsonl`: how to generate `count` labeled positives of one kind.
///
/// The secret is `prefix` plus `len` random characters of `alphabet`; `context` is the text
/// around it, with `{}` where the secret goes. Several specs may share a kind, one per context.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub kind: String,
    pub prefix: String,
    pub alphabet: Alphabet,
    pub len: usize,
    pub count: usize,
    pub context: String,
}

/// A generated positive: a document with one secret in it and the secret's byte range.
#[derive(Clone, Debug)]
pub struct Positive {
    pub kind: String,
    pub text: Vec<u8>,
    pub secret: Range<usize>,
}

#[derive(Debug)]
pub enum CorpusError {
    Io(PathBuf, io::Error),
    Spec { line: usize, reason: String },
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(path, e) => write!(f, "{}: {e}", path.display()),
            Self::Spec { line, reason } => write!(f, "corpus spec line {line}: {reason}"),
        }
    }
}

impl std::error::Error for CorpusError {}

/// Parses the JSON Lines of a spec file; blank lines are skipped.
pub fn parse_specs(text: &str) -> Result<Vec<Spec>, CorpusError> {
    let mut specs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line_no = i.saturating_add(1);
        if line.trim().is_empty() {
            continue;
        }
        let bad = |reason: String| CorpusError::Spec { line: line_no, reason };
        let spec: Spec = serde_json::from_str(line).map_err(|e| bad(e.to_string()))?;
        if spec.context.matches("{}").count() != 1 {
            return Err(bad("context needs exactly one `{}`".into()));
        }
        if spec.len == 0 || spec.count == 0 || spec.kind.is_empty() {
            return Err(bad("kind, len and count must not be empty or 0".into()));
        }
        specs.push(spec);
    }
    Ok(specs)
}

/// Generates every spec's positives. The same specs and seed give the same positives.
pub fn generate(specs: &[Spec], seed: u64) -> Vec<Positive> {
    let mut out = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let mut rng = Rng::new(seed ^ (index as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93));
        let chars = spec.alphabet.chars();
        let (before, after) = spec.context.split_once("{}").unwrap_or((&spec.context, ""));
        for _ in 0..spec.count {
            let mut secret = spec.prefix.clone().into_bytes();
            secret.extend((0..spec.len).map(|_| chars[rng.below(chars.len())]));
            let mut text = before.as_bytes().to_vec();
            let start = text.len();
            text.extend_from_slice(&secret);
            let end = text.len();
            text.extend_from_slice(after.as_bytes());
            out.push(Positive { kind: spec.kind.clone(), text, secret: start..end });
        }
    }
    out
}

/// Where the negatives come from, relative to the repository root: ordinary prose and code.
/// `erk-scan` and `erk-eval` are left out, because their tests and specs hold secret-shaped
/// strings on purpose.
const NEGATIVE_FILES: &[&str] = &["AGENTS.md", "CONTRIBUTING.md", "README.md", "SECURITY.md"];
const NEGATIVE_DIRS: &[(&str, &str)] = &[("apps", "rs"), ("crates", "rs"), ("crates", "md"), ("docs", "md")];
const SKIPPED_CRATES: &[&str] = &["erk-eval", "erk-scan"];

/// The files that count as ordinary text, sorted, as repository-relative paths.
pub fn negative_paths(root: &Path) -> Result<Vec<PathBuf>, CorpusError> {
    let mut found = Vec::new();
    for file in NEGATIVE_FILES {
        if root.join(file).is_file() {
            found.push(PathBuf::from(file));
        }
    }
    for (dir, ext) in NEGATIVE_DIRS {
        walk(root, Path::new(dir), ext, &mut found)?;
    }
    found.sort();
    found.dedup();
    Ok(found)
}

fn walk(root: &Path, rel: &Path, ext: &str, found: &mut Vec<PathBuf>) -> Result<(), CorpusError> {
    let dir = root.join(rel);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CorpusError::Io(dir, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| CorpusError::Io(dir.clone(), e))?;
        let name = entry.file_name();
        let path = rel.join(&name);
        let kind = entry.file_type().map_err(|e| CorpusError::Io(dir.clone(), e))?;
        if kind.is_dir() {
            let skipped = rel.starts_with("crates") && rel.components().count() == 1 && SKIPPED_CRATES.iter().any(|c| name == *c);
            if !skipped && name != "target" && name != "node_modules" {
                walk(root, &path, ext, found)?;
            }
        } else if kind.is_file() && path.extension().is_some_and(|e| e == ext) {
            found.push(path);
        }
    }
    Ok(())
}

/// Reads the negatives: `(path, bytes)`, in path order.
pub fn read_negatives(root: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, CorpusError> {
    negative_paths(root)?
        .into_iter()
        .map(|p| {
            let bytes = fs::read(root.join(&p)).map_err(|e| CorpusError::Io(p.clone(), e))?;
            Ok((p, bytes))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = r#"{"kind":"github-pat","prefix":"ghp_","alphabet":"alnum","len":36,"count":3,"context":"export T={} # x"}"#;

    #[test]
    fn generates_labeled_positives() {
        let specs = parse_specs(LINE).expect("valid");
        let positives = generate(&specs, 1);
        assert_eq!(positives.len(), 3);
        for p in &positives {
            let secret = &p.text[p.secret.clone()];
            assert_eq!(secret.len(), 40);
            assert!(secret.starts_with(b"ghp_"));
            assert!(secret[4..].iter().all(u8::is_ascii_alphanumeric));
            assert!(p.text.starts_with(b"export T="));
            assert!(p.text.ends_with(b" # x"));
        }
        assert_ne!(positives[0].text, positives[1].text);
    }

    #[test]
    fn same_seed_same_corpus_other_seed_other_secrets() {
        let specs = parse_specs(LINE).expect("valid");
        let texts = |seed| generate(&specs, seed).into_iter().map(|p| p.text).collect::<Vec<_>>();
        assert_eq!(texts(1), texts(1));
        assert_ne!(texts(1), texts(2));
    }

    #[test]
    fn rejects_bad_specs() {
        for bad in [
            r#"{"kind":"k","prefix":"p","alphabet":"hex","len":4,"count":1,"context":"no slot"}"#,
            r#"{"kind":"k","prefix":"p","alphabet":"hex","len":4,"count":1,"context":"{} {}"}"#,
            r#"{"kind":"k","prefix":"p","alphabet":"hex","len":0,"count":1,"context":"{}"}"#,
            r#"{"kind":"k","prefix":"p","alphabet":"hex","len":4,"count":1,"context":"{}","extra":1}"#,
            "not json",
        ] {
            assert!(parse_specs(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_specs("\n\n").expect("valid"), Vec::new());
    }
}

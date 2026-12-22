//! `erk known`: enroll, list and remove the user's own known secrets by keyed hashes.
//!
//! Values come from environment variables or a dotenv-style file, are handed to `erk-store` and
//! then dropped. No command prints, logs or stores a secret in clear; labels, entry counts and
//! line numbers are the only things reported.
//!
//! erk is a best effort, not a guarantee: a transformed or unenrolled secret is missed.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use erk_scan::{MAX_SECRET_LEN, MIN_SECRET_LEN};
use erk_store::Store;

const MAX_LABEL_LEN: usize = 64;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Directory holding the store (`known.json`) and its key (`key`).
    ///
    /// Defaults to `$XDG_DATA_HOME/erk`, else `$HOME/.local/share/erk` on Unix or
    /// `%APPDATA%\erk` on Windows.
    #[arg(long, global = true, value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Enroll secrets from environment variables or a dotenv-style file.
    ///
    /// Values shorter than 16 bytes or longer than 4096 bytes are skipped and counted. Labels are
    /// clear text: do not put a secret in a label. Nothing prints or stores a value in clear.
    ///
    /// The store is saved once: if a label is refused or the save fails, nothing is added.
    Add(AddArgs),
    /// Print the stored labels, sorted, one per line.
    List,
    /// Remove the entry for LABEL.
    Remove(RemoveArgs),
}

#[derive(clap::Args)]
pub(crate) struct AddArgs {
    /// Environment variables whose values to enroll (the label defaults to the variable name).
    #[arg(long, value_name = "VAR", num_args = 1.., required_unless_present = "from_file", conflicts_with = "from_file")]
    pub(crate) from_env: Vec<String>,
    /// Dotenv-style file whose KEY=VALUE entries to enroll (the label defaults to KEY).
    #[arg(long, value_name = "PATH", conflicts_with = "from_env")]
    pub(crate) from_file: Option<PathBuf>,
    /// Use LABEL instead of the variable name or KEY (single entry only).
    #[arg(long, value_name = "LABEL")]
    pub(crate) label: Option<String>,
}

#[derive(clap::Args)]
pub(crate) struct RemoveArgs {
    /// Label of the entry to remove (never put a secret in a label).
    #[arg(value_name = "LABEL")]
    pub(crate) label: String,
}

/// Runs a `known` subcommand: `0` success, `1` absent (`remove`), `2` error (nothing on stdout).
pub(crate) fn run(args: Args) -> u8 {
    match run_inner(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

fn run_inner(args: &Args) -> Result<u8, String> {
    let state_dir = resolve_state_dir(args.state_dir.as_deref())?;
    match &args.command {
        Command::Add(add) => add_secrets(&state_dir, add).map(|()| 0),
        Command::List => {
            let store = open_store(&state_dir)?;
            let labels = store.list();
            if !labels.is_empty() {
                let mut out = labels.join("\n");
                out.push('\n');
                super::io::write_stdout(out.as_bytes())?;
            }
            Ok(0)
        }
        Command::Remove(remove) => {
            let mut store = open_store(&state_dir)?;
            let label = remove.label.as_str();
            let removed = store.remove(label).map_err(|err| format!("erk: {err}"))?;
            if removed {
                super::io::write_stdout(format!("removed {label}\n").as_bytes())?;
                Ok(0)
            } else {
                eprintln!("erk: no known secret labeled `{label}`");
                Ok(1)
            }
        }
    }
}

pub(crate) fn resolve_state_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Some(xdg) = env_dir("XDG_DATA_HOME") {
        return Ok(xdg.join("erk"));
    }
    #[cfg(windows)]
    if let Some(appdata) = env_dir("APPDATA") {
        return Ok(appdata.join("erk"));
    }
    #[cfg(not(windows))]
    if let Some(home) = env_dir("HOME") {
        return Ok(home.join(".local").join("share").join("erk"));
    }
    Err("erk: no state directory: pass --state-dir or set the platform data directory".to_owned())
}

fn env_dir(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() { None } else { Some(PathBuf::from(value)) }
}

/// The state directory for `scan` and `redact`: an explicit `--state-dir`, else the platform
/// default; `Ok(None)` when there is no default directory at all, so those commands can still run
/// with the built-in detectors and no known-secret store. A store that exists at a resolved
/// directory is still opened and validated (errors fail closed).
pub(crate) fn resolve_optional_state_dir(explicit: Option<&Path>) -> Result<Option<PathBuf>, String> {
    match resolve_state_dir(explicit) {
        Ok(dir) => Ok(Some(dir)),
        Err(_) if explicit.is_none() => Ok(None),
        Err(message) => Err(message),
    }
}

fn open_store(state_dir: &Path) -> Result<Store, String> {
    Store::open(state_dir.join("known.json"), state_dir.join("key")).map_err(|err| format!("erk: {err}"))
}

/// A label and its value, held only until it is enrolled and then dropped. No `Debug`.
struct Candidate {
    label: String,
    value: String,
}

fn add_secrets(state_dir: &Path, add: &AddArgs) -> Result<(), String> {
    let candidates = if add.from_file.is_some() { candidates_from_file(add)? } else { candidates_from_env(add)? };
    let mut labels = BTreeSet::new();
    for candidate in &candidates {
        if !labels.insert(candidate.label.as_str()) {
            return Err(format!("erk: duplicate label `{}`", candidate.label));
        }
    }
    let mut store = open_store(state_dir)?;
    let Added { labels, short, long } = enroll(&mut store, &candidates)?;

    if !labels.is_empty() {
        let mut out = String::new();
        for label in &labels {
            let _ = writeln!(out, "added {label}");
        }
        super::io::write_stdout(out.as_bytes())?;
    }
    if short > 0 {
        eprintln!("skipped {short} {} shorter than {MIN_SECRET_LEN} bytes", value_word(short));
    }
    if long > 0 {
        eprintln!("skipped {long} {} longer than {MAX_SECRET_LEN} bytes", value_word(long));
    }
    Ok(())
}

/// What [`enroll`] added, and how many values it skipped for their length.
struct Added<'a> {
    labels: Vec<&'a str>,
    short: usize,
    long: usize,
}

/// Adds the candidates whose values have an allowed length, all in one save of the store. If a label
/// exists or is refused, or the save fails, none is added.
fn enroll<'a>(store: &mut Store, candidates: &'a [Candidate]) -> Result<Added<'a>, String> {
    existing_label(store, candidates)?;
    let short = candidates.iter().filter(|candidate| candidate.value.len() < MIN_SECRET_LEN).count();
    let long = candidates.iter().filter(|candidate| candidate.value.len() > MAX_SECRET_LEN).count();
    let fits = |candidate: &&Candidate| (MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&candidate.value.len());
    let added = store.add_all(candidates.iter().filter(fits).map(|candidate| (candidate.label.as_str(), candidate.value.as_bytes())));
    if let Err(err) = added {
        // Another process may have added one of the labels since; the store then holds it now.
        existing_label(store, candidates)?;
        return Err(format!("erk: {err}"));
    }
    Ok(Added { labels: candidates.iter().filter(fits).map(|candidate| candidate.label.as_str()).collect(), short, long })
}

/// An error that names the first candidate whose label the store has.
fn existing_label(store: &Store, candidates: &[Candidate]) -> Result<(), String> {
    let existing: BTreeSet<&str> = store.list().into_iter().collect();
    match candidates.iter().find(|candidate| existing.contains(candidate.label.as_str())) {
        Some(candidate) => Err(format!("erk: label `{}` already exists", candidate.label)),
        None => Ok(()),
    }
}

fn value_word(count: usize) -> &'static str {
    if count == 1 { "value" } else { "values" }
}

fn candidates_from_env(add: &AddArgs) -> Result<Vec<Candidate>, String> {
    if add.label.is_some() && add.from_env.len() > 1 {
        return Err("erk: --label can only be used with one environment variable".to_owned());
    }
    let mut candidates = Vec::new();
    for var in &add.from_env {
        match std::env::var(var) {
            Ok(value) => {
                let label = add.label.clone().unwrap_or_else(|| var.clone());
                candidates.push(Candidate { label, value });
            }
            Err(std::env::VarError::NotPresent) => {
                return Err(format!("erk: environment variable `{var}` is not set"));
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("erk: environment variable `{var}` is not valid UTF-8"));
            }
        }
    }
    Ok(candidates)
}

fn candidates_from_file(add: &AddArgs) -> Result<Vec<Candidate>, String> {
    let Some(path) = add.from_file.as_deref() else {
        return Err("erk: --from-file needs a path".to_owned());
    };
    let text = std::fs::read_to_string(path).map_err(|err| format!("erk: {}: {err}", path.display()))?;
    let mut entries = parse_dotenv(&text).map_err(|err| match err {
        ParseError::MalformedLine(line) => format!("erk: {}: malformed line {line}", path.display()),
        ParseError::DuplicateLabel(label) => format!("erk: duplicate label `{label}`"),
    })?;
    if let Some(label) = &add.label {
        let [entry] = entries.as_mut_slice() else {
            return Err("erk: --label can only be used with one entry in the file".to_owned());
        };
        entry.label.clone_from(label);
    }
    Ok(entries.into_iter().map(|entry| Candidate { label: entry.label, value: entry.value }).collect())
}

/// One parsed dotenv entry. Never derive `Debug`: it holds the value.
struct ParsedEntry {
    label: String,
    value: String,
}

/// A dotenv line could not be parsed. Holds only a line number or a label, never a value or line.
#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    MalformedLine(usize),
    DuplicateLabel(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedLine(line) => write!(f, "malformed line {line}"),
            Self::DuplicateLabel(label) => write!(f, "duplicate label `{label}`"),
        }
    }
}

/// Parses a dotenv-style file: blank lines and `#` comments are ignored, an optional `export `
/// prefix is stripped, `KEY=VALUE` splits on the first `=`, surrounding whitespace is trimmed and
/// matching surrounding quotes are stripped (`\"` and `\\` are unescaped inside double quotes, with
/// no interpolation). Duplicate keys and malformed lines fail with only a label or line number.
fn parse_dotenv(text: &str) -> Result<Vec<ParsedEntry>, ParseError> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for (line_no, raw) in (1usize..).zip(text.lines()) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((key, value)) = line.split_once('=') else {
            return Err(ParseError::MalformedLine(line_no));
        };
        let key = key.trim();
        if !valid_label(key) {
            return Err(ParseError::MalformedLine(line_no));
        }
        if !seen.insert(key.to_owned()) {
            return Err(ParseError::DuplicateLabel(key.to_owned()));
        }
        entries.push(ParsedEntry { label: key.to_owned(), value: parse_value(value) });
    }
    Ok(entries)
}

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_LEN && !label.chars().any(char::is_control)
}

fn parse_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') | None => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')) {
        return inner.to_owned();
    }
    trimmed.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_137_the_values_of_one_file_are_saved_once() {
        let scratch = erk_testkit::Scratch::new("known-saves");
        let mut candidates: Vec<Candidate> =
            (0..100).map(|i| Candidate { label: format!("K{i}"), value: format!("a value of its own {i}") }).collect();
        candidates.push(Candidate { label: "SHORT".to_owned(), value: "short".to_owned() });
        candidates.push(Candidate { label: "LONG".to_owned(), value: "x".repeat(MAX_SECRET_LEN + 1) });
        let mut store = open_store(scratch.path()).expect("open");
        let added = enroll(&mut store, &candidates).expect("enroll");
        assert_eq!((added.labels.len(), added.short, added.long), (100, 1, 1));
        assert_eq!((store.list().len(), store.saves()), (100, 1));
    }

    #[test]
    fn a_label_another_process_added_meanwhile_is_named_and_nothing_is_added() {
        let scratch = erk_testkit::Scratch::new("known-meanwhile");
        let mut store = open_store(scratch.path()).expect("open");
        open_store(scratch.path()).expect("open").add("TWO", b"added by another one").expect("add");
        let candidates = ["ONE", "TWO"].map(|label| Candidate { label: label.to_owned(), value: "a value of its own".to_owned() });
        let err = enroll(&mut store, &candidates).err().expect("refused");
        assert_eq!(err, "erk: label `TWO` already exists");
        assert_eq!(open_store(scratch.path()).expect("open").list(), ["TWO"]);
    }

    #[test]
    fn parse_dotenv_handles_comments_export_quotes_and_escapes() {
        let text = concat!(
            "\n",
            "# comment\n",
            "  # indented comment\n",
            "export FIRST=one\n",
            " SECOND = \"two words\" \n",
            "export  SPACED=trimmed\n",
            "THIRD='three \\n words'\n",
            "FOURTH=\"a \\\"quote\\\" and \\\\ slash and \\n stay\"\n",
            "FIFTH=# literal\n",
            "SIXTH=\"\"\n",
            "SEVENTH=  padded value  \n",
        );
        let entries = parse_dotenv(text).expect("parse");
        let got: Vec<(&str, &str)> = entries.iter().map(|e| (e.label.as_str(), e.value.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("FIRST", "one"),
                ("SECOND", "two words"),
                ("SPACED", "trimmed"),
                ("THIRD", r"three \n words"),
                ("FOURTH", r#"a "quote" and \ slash and \n stay"#),
                ("FIFTH", "# literal"),
                ("SIXTH", ""),
                ("SEVENTH", "padded value"),
            ]
        );
    }

    #[test]
    fn parse_dotenv_malformed_lines_report_the_line_number_only() {
        let err = parse_dotenv("GOOD=one\nnot a pair\n").err().expect("malformed line");
        assert_eq!(err, ParseError::MalformedLine(2));
        assert_eq!(err.to_string(), "malformed line 2");
        assert!(!err.to_string().contains("not a pair"));

        let err = parse_dotenv("=value\n").err().expect("empty key");
        assert_eq!(err, ParseError::MalformedLine(1));

        let long_key = format!("{}=value\n", "k".repeat(65));
        let err = parse_dotenv(&long_key).err().expect("long key");
        assert_eq!(err, ParseError::MalformedLine(1));

        let err = parse_dotenv("BAD\tKEY=value\n").err().expect("control in key");
        assert_eq!(err, ParseError::MalformedLine(1));
    }

    #[test]
    fn parse_dotenv_duplicate_keys_name_only_the_label() {
        let err = parse_dotenv("DUP=first value\nDUP=second value\n").err().expect("duplicate");
        assert_eq!(err, ParseError::DuplicateLabel("DUP".to_owned()));
        assert_eq!(err.to_string(), "duplicate label `DUP`");
        assert!(!err.to_string().contains("first value"));
        assert!(!err.to_string().contains("second value"));
    }
}

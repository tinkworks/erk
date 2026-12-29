//! `erk harmless`: mark a string as harmless once, so that the entropy detector drops it from then on.
//!
//! The string is one that `erk scan` reports as `high-entropy`, named by its place in the text, so
//! nobody has to copy it out. It is kept as a keyed hash in `harmless.json`, beside the known
//! secrets and under the same key. No command prints it.

#![deny(clippy::arithmetic_side_effects)]

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use erk_scan::{Finding, MAX_SECRET_LEN};
use erk_store::Store;

use super::io::{HARMLESS_FILE, Lines, existing_store, open_store};

/// The one kind of finding that can be marked.
const MARKABLE: &str = "high-entropy";

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Directory holding the marked strings (`harmless.json`) and their key (`key`).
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
    /// Mark the string of one `high-entropy` finding in FILE (or stdin) as harmless.
    ///
    /// The text is scanned as `erk scan FILE` does, and the string is the one that reports at
    /// `--at`. Look at it first: once marked, that exact string is let through in every text.
    Add(AddArgs),
    /// Print the labels of the marked strings, sorted, one per line.
    List,
    /// Remove the mark named LABEL, so its string is flagged again.
    Remove(RemoveArgs),
}

#[derive(clap::Args)]
pub(crate) struct AddArgs {
    /// Text that holds the string, or `-` for stdin. Omit to read stdin.
    #[arg(value_name = "FILE")]
    pub(crate) file: Option<PathBuf>,
    /// Where `erk scan FILE` reports the string. Needed when the text has more than one finding.
    #[arg(long, value_name = "LINE[:COLUMN]")]
    pub(crate) at: Option<Place>,
    /// A name for the mark, in clear text: do not put a secret in it. Defaults to `item-<number>`.
    #[arg(long, value_name = "LABEL")]
    pub(crate) label: Option<String>,
}

#[derive(clap::Args)]
pub(crate) struct RemoveArgs {
    /// Label of the mark to remove.
    #[arg(value_name = "LABEL")]
    pub(crate) label: String,
}

/// A line, and maybe a byte column, both from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    line: usize,
    column: Option<usize>,
}

impl FromStr for Place {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let number = |part: &str| part.parse::<usize>().ok().filter(|&n| n > 0).ok_or("expected LINE or LINE:COLUMN, from 1".to_owned());
        match text.split_once(':') {
            Some((line, column)) => Ok(Self { line: number(line)?, column: Some(number(column)?) }),
            None => Ok(Self { line: number(text)?, column: None }),
        }
    }
}

/// Runs a `harmless` subcommand: `0` success, `1` absent (`remove`), `2` error (nothing on stdout).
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
    let state_dir = super::known::resolve_state_dir(args.state_dir.as_deref())?;
    match &args.command {
        Command::Add(add) => mark(&state_dir, add).map(|()| 0),
        Command::List => {
            let store = existing_store(&state_dir, HARMLESS_FILE)?;
            let labels: String = store.iter().flat_map(Store::list).flat_map(|label| [label, "\n"]).collect();
            super::io::write_stdout(labels.as_bytes())?;
            Ok(0)
        }
        Command::Remove(remove) => {
            let label = remove.label.as_str();
            let removed = match existing_store(&state_dir, HARMLESS_FILE)? {
                Some(mut store) => store.remove(label).map_err(|err| format!("erk: {err}"))?,
                None => false,
            };
            if removed {
                super::io::write_stdout(format!("removed {label}\n").as_bytes())?;
                Ok(0)
            } else {
                eprintln!("erk: no string marked as harmless is labeled `{label}`");
                Ok(1)
            }
        }
    }
}

fn mark(state_dir: &Path, add: &AddArgs) -> Result<(), String> {
    let (_, input) = super::io::read_input(add.file.as_deref())?;
    let before = super::io::scan(&input, Some(state_dir))?;
    let (finding, place) = choose(before.report.findings(), &input, add.at)?;
    let range = finding.range();
    if range.len() > MAX_SECRET_LEN {
        return Err(format!("erk: the string at {place} is longer than {MAX_SECRET_LEN} bytes and cannot be marked"));
    }
    let text = input.get(range.clone()).unwrap_or_default();
    let mut store = open_store(state_dir, HARMLESS_FILE)?;
    let label = add.label.clone().unwrap_or_else(|| free_label(&store.list()));
    store.add(&label, text).map_err(|err| match err {
        erk_store::StoreError::DuplicateLabel => format!("erk: label `{label}` already exists"),
        err => format!("erk: {err}"),
    })?;
    // Said and kept, or neither.
    let told = still_found(state_dir, &input, &range, &place).and_then(|left| {
        super::io::write_stdout(format!("marked {label}\n").as_bytes())?;
        Ok(left)
    });
    match told {
        Ok(Some(longer)) => {
            eprintln!(
                "erk: the string is still part of a longer one, reported at {longer}; if all of that is harmless too, mark it as well"
            );
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(message) => match store.remove(&label) {
            Ok(_) => Err(format!("{message}; nothing was marked")),
            Err(err) => Err(format!("{message}; and the mark `{label}` could not be taken back: {err}")),
        },
    }
}

/// Now that the string at `range` is marked, where a longer one that holds it is reported, if one is.
/// An error if another detector finds the string: the mark would have no effect on that.
fn still_found(state_dir: &Path, input: &[u8], range: &Range<usize>, place: &str) -> Result<Option<String>, String> {
    let scanner = super::io::scanner(Some(state_dir))?;
    let scan = |text: &[u8]| scanner.scan(text).map_err(|err| format!("erk: {err}"));
    let also = |found: &Finding| format!("erk: the string at {place} is also found as `{}`, so it cannot be marked", found.kind());
    // On its own first: in the text, a longer finding around it may hide that a detector finds it.
    // A `high-entropy` finding there says nothing: a URL's value, say, is read differently outside its URL.
    let alone = scan(input.get(range.clone()).unwrap_or_default())?;
    if let Some(found) = alone.report.findings().iter().find(|found| found.kind().name() != MARKABLE) {
        return Err(also(found));
    }
    let after = scan(input)?;
    match after.report.findings().iter().find(|left| left.range().start < range.end && range.start < left.range().end) {
        Some(left) if left.kind().name() != MARKABLE || left.range() == *range => Err(also(left)),
        Some(left) => {
            let (line, column) = Lines::new(input).line_col(left.range().start);
            Ok(Some(format!("{line}:{column}")))
        }
        None => Ok(None),
    }
}

/// The finding to mark and its place as `line:column`: the one at `at`, or the only one.
fn choose<'a>(findings: &'a [Finding], input: &[u8], at: Option<Place>) -> Result<(&'a Finding, String), String> {
    let mut lines = Lines::new(input);
    let mut found = findings.iter().filter_map(|finding| {
        let (line, column) = lines.line_col(finding.range().start);
        let chosen = at.is_none_or(|at| at.line == line && at.column.is_none_or(|c| c == column));
        chosen.then(|| (finding, format!("{line}:{column}")))
    });
    let place = if at.is_some() { "at that place" } else { "in that text" };
    let Some((finding, shown)) = found.next() else {
        return Err(format!("erk: nothing is flagged {place}"));
    };
    if found.next().is_some() {
        return Err(format!("erk: more than one string is flagged {place}; name one with --at LINE:COLUMN, as `erk scan` reports it"));
    }
    if finding.kind().name() != MARKABLE {
        return Err(format!("erk: the finding at {shown} is `{}`; only a `{MARKABLE}` one can be marked as harmless", finding.kind()));
    }
    Ok((finding, shown))
}

/// The first of `item-1`, `item-2` and so on that is not in `labels`.
fn free_label(labels: &[&str]) -> String {
    let mut number = 1usize;
    loop {
        let label = format!("item-{number}");
        if !labels.contains(&label.as_str()) {
            return label;
        }
        number = number.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_a_line_and_maybe_a_column_from_1() {
        assert_eq!("12".parse(), Ok(Place { line: 12, column: None }));
        assert_eq!("12:8".parse(), Ok(Place { line: 12, column: Some(8) }));
        for bad in ["", "0", "1:0", "1:", ":1", "1:2:3", "-1", "x", "99999999999999999999999"] {
            assert!(bad.parse::<Place>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_free_label_fills_the_first_gap() {
        assert_eq!(free_label(&[]), "item-1");
        assert_eq!(free_label(&["item-1", "item-3", "other"]), "item-2");
    }
}

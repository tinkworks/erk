//! Shared input, output and reporting for `scan` and `redact`.

use std::io::{Read as _, Write as _};
use std::path::Path;

use erk_scan::{
    Classifier, DecisionPolicy, Limits, Report, ReportDoc, Scan, Scanner, builtin, builtin_with_classifier, builtin_with_harmless,
};
use erk_store::Store;

/// The store of known secrets, in the state directory.
pub(crate) const KNOWN_FILE: &str = "known.json";
/// The store of strings marked as harmless, in the state directory.
pub(crate) const HARMLESS_FILE: &str = "harmless.json";

/// Reads the whole input, bounded one byte past the scanner's limit so an oversized input
/// fails in the scanner (exit 2) instead of being read without bound. `-` or no file is stdin.
///
/// Returns the source label (`None` for stdin) and the bytes. On error the message names the
/// path, never the input.
pub(crate) fn read_input(file: Option<&Path>) -> Result<(Option<String>, Vec<u8>), String> {
    let limit = u64::try_from(Limits::default().max_input_bytes).unwrap_or(u64::MAX).saturating_add(1);
    if file.is_none_or(|f| f == Path::new("-")) {
        let mut bytes = Vec::new();
        std::io::stdin().lock().take(limit).read_to_end(&mut bytes).map_err(|e| format!("erk: stdin: {e}"))?;
        return Ok((None, bytes));
    }
    let path = file.expect("a file that is not stdin");
    let mut bytes = Vec::new();
    std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut bytes)).map_err(|e| format!("erk: {}: {e}", path.display()))?;
    Ok((Some(path.to_string_lossy().into_owned()), bytes))
}

/// Loads the optional tot classifier configured by `ERK_CLASSIFIER_MODEL` and
/// `ERK_CLASSIFIER_PIN`.
///
/// Neither set is no classifier and unchanged scanning. With the feature enabled the pair must
/// name a readable model whose tot model id matches the pin; a partial, invalid or mismatched pair
/// is a safe error (no model or input bytes). Without the feature, any set variable is an error
/// naming the feature, so an explicitly configured classifier never silently degrades to no model.
fn configured_classifier() -> Result<Option<Box<dyn Classifier>>, String> {
    #[cfg(feature = "tot-classifier")]
    {
        erk_tot::load_from_env().map_err(|err| format!("erk: {err}"))
    }
    #[cfg(not(feature = "tot-classifier"))]
    {
        if std::env::var_os("ERK_CLASSIFIER_MODEL").is_some() || std::env::var_os("ERK_CLASSIFIER_PIN").is_some() {
            return Err(
                "erk: ERK_CLASSIFIER_MODEL/ERK_CLASSIFIER_PIN is set, but this build has no tot-classifier feature (rebuild with --features tot-classifier)"
                    .to_owned(),
            );
        }
        Ok(None)
    }
}

/// A default built-in scanner, with the configured classifier attached to entropy candidates only
/// when one is loaded. Policy is the provisional `DecisionPolicy::DEFAULT` pending tot#13.
fn builtin_scanner(classifier: Option<Box<dyn Classifier>>) -> Scanner {
    match classifier {
        Some(classifier) => Scanner::with_classifier(classifier, DecisionPolicy::DEFAULT),
        None => Scanner::default(),
    }
}

/// Refuses a state directory that has a store and no key file, naming the store: the key cannot be
/// made again, so nothing in the store would match. We fail closed instead of skipping it silently,
/// and never make a second key.
pub(crate) fn check_key(state_dir: &Path) -> Result<(), String> {
    let key_path = state_dir.join("key");
    for (file, name, unmatched) in [(KNOWN_FILE, "known", "known secrets"), (HARMLESS_FILE, "harmless", "strings marked as harmless")] {
        let store_path = state_dir.join(file);
        // The store first: a first use at the same time makes the key before the store.
        if path_exists(&store_path)? && !path_exists(&key_path)? {
            return Err(format!(
                "erk: {name} store {} has no key file {}; {unmatched} cannot be matched (put the key back, or remove the store and add them again)",
                store_path.display(),
                key_path.display()
            ));
        }
    }
    Ok(())
}

/// The store at `<state_dir>/<file>`, or `None` if there is neither that file nor a key; creates
/// nothing. A key with no store file is still checked, and gives an empty store.
pub(crate) fn existing_store(state_dir: &Path, file: &str) -> Result<Option<Store>, String> {
    check_key(state_dir)?;
    if !path_exists(&state_dir.join("key"))? {
        return Ok(None);
    }
    open_store(state_dir, file).map(Some)
}

/// Opens the store at `<state_dir>/<file>`, making the key if the directory has no store yet.
pub(crate) fn open_store(state_dir: &Path, file: &str) -> Result<Store, String> {
    check_key(state_dir)?;
    Store::open(state_dir.join(file), state_dir.join("key")).map_err(|err| format!("erk: {err}"))
}

/// Builds the scanner for a run from `state_dir` without creating or changing anything.
///
/// With no store, the built-in detectors run (plus the configured classifier on entropy
/// candidates, if any). The entries of `known.json` become a known-secret matcher after the
/// built-in detectors, and the entropy detector drops the strings of `harmless.json`; an empty
/// store changes nothing. Errors ([`existing_store`]) quote no secret or file content.
fn scanner_for(state_dir: &Path, classifier: Option<Box<dyn Classifier>>) -> Result<Scanner, String> {
    let filled = |file| existing_store(state_dir, file).map(|store| store.filter(|store| !store.entries().is_empty()));
    let known = filled(KNOWN_FILE)?;
    let harmless = filled(HARMLESS_FILE)?;
    if known.is_none() && harmless.is_none() {
        return Ok(builtin_scanner(classifier));
    }
    let mut detectors = match (harmless, classifier) {
        (Some(store), classifier) => {
            builtin_with_harmless(store.harmless(), classifier.map(|classifier| (classifier, DecisionPolicy::DEFAULT)))
        }
        (None, Some(classifier)) => builtin_with_classifier(classifier, DecisionPolicy::DEFAULT),
        (None, None) => builtin(),
    };
    if let Some(store) = known {
        detectors.push(Box::new(store.matcher().map_err(|err| format!("erk: {err}"))?));
    }
    Ok(Scanner::new(detectors))
}

fn path_exists(path: &Path) -> Result<bool, String> {
    match std::fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("erk: {}: {err}", path.display())),
    }
}

/// Builds the scanner for a run with the built-in detectors, the optional classifier configured by
/// the environment, and any enrolled known secrets in `state_dir`, or with only the built-in
/// detectors and classifier when there is no state directory.
pub(crate) fn scanner(state_dir: Option<&Path>) -> Result<Scanner, String> {
    let classifier = configured_classifier()?;
    match state_dir {
        Some(dir) => scanner_for(dir, classifier),
        None => Ok(builtin_scanner(classifier)),
    }
}

/// Scans `input` with the built-in detectors and any enrolled known secrets in `state_dir`, or
/// with only the built-in detectors when there is no state directory. A scan error names no byte
/// of the input.
pub(crate) fn scan(input: &[u8], state_dir: Option<&Path>) -> Result<Scan, String> {
    scanner(state_dir)?.scan(input).map_err(|e| format!("erk: {e}"))
}

/// `0` when nothing was found, `1` when at least one secret was found.
pub(crate) fn exit_code(report: &Report) -> u8 {
    u8::from(!report.is_empty())
}

/// Writes `bytes` to stdout.
pub(crate) fn write_stdout(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(bytes).and_then(|()| stdout.flush()).map_err(|e| format!("erk: stdout: {e}"))
}

/// Writes `bytes` to stderr.
pub(crate) fn write_stderr(bytes: &[u8]) -> Result<(), String> {
    let mut stderr = std::io::stderr().lock();
    stderr.write_all(bytes).and_then(|()| stderr.flush()).map_err(|e| format!("erk: stderr: {e}"))
}

/// The versioned JSON summary both commands print with `--json`: the canonical
/// [`ReportDoc::to_json_with`] output (names scanned, strings bounded), one line with no trailing newline (the caller adds it).
pub(crate) fn json_summary(source: Option<&str>, report: &Report, scanner: &Scanner) -> String {
    ReportDoc::from_report(report, source).to_json_with(scanner)
}

/// The 1-based line and byte column of byte offsets of one text, asked in rising order: each byte is
/// read once, however many offsets there are (#117).
pub(crate) struct Lines<'a> {
    input: &'a [u8],
    /// The bytes before this offset were read.
    at: usize,
    line: usize,
    /// Where the line that holds `at` starts.
    start: usize,
}

impl<'a> Lines<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input, at: 0, line: 1, start: 0 }
    }

    /// The line and column of `offset`. An offset before the last one asked is read from the start.
    pub(crate) fn line_col(&mut self, offset: usize) -> (usize, usize) {
        if offset < self.at {
            *self = Self::new(self.input);
        }
        let unread = self.input.get(self.at..offset).unwrap_or_default();
        super::work::add(unread.len());
        for (i, _) in unread.iter().enumerate().filter(|&(_, &b)| b == b'\n') {
            self.line = self.line.saturating_add(1);
            self.start = self.at.saturating_add(i).saturating_add(1);
        }
        self.at = offset;
        (self.line, offset.saturating_sub(self.start).saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::Lines;

    /// The line and column of `offset`, read from the start of the text.
    fn from_the_start(input: &[u8], offset: usize) -> (usize, usize) {
        let lines: Vec<&[u8]> = input[..offset].split(|&b| b == b'\n').collect();
        (lines.len(), lines.last().map_or(0, |last| last.len()) + 1)
    }

    #[test]
    fn lines_and_columns_are_those_read_from_the_start_in_any_order() {
        let input = b"\nab\r\n\n\xc3\xa9 last";
        let rising: Vec<usize> = (0..=input.len()).collect();
        let every_third: Vec<usize> = rising.iter().copied().step_by(3).collect();
        let falling: Vec<usize> = rising.iter().rev().copied().collect();
        for offsets in [rising, every_third, falling, vec![4, 4, 5]] {
            let mut lines = Lines::new(input);
            for offset in offsets {
                assert_eq!(lines.line_col(offset), from_the_start(input, offset), "offset {offset}");
            }
        }
    }
}

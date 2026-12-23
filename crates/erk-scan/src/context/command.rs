//! A command that prints a secret kept elsewhere, in the middle of a shell line: the token of
//! `GH_TOKEN=$(gh auth token) gh pr list` and of `gh api --token=$(gh auth token) user`.
//!
//! The command is no secret, but what stands beside it may be. The shell joins `$(gh auth token)hunter2x`
//! and `"$(gh auth token)"hunter2x` into one word, so either is a hit, and so is a line that sets a
//! variable and then holds anything but plain words ([`before_plain_words`]).

use super::{QUOTES, get, is_blank, line_end, mentions_secret, skip};

/// Each command has nothing in it that could be a secret. Only these exact bytes are a reference: any
/// other command substitution may hold the secret.
pub(super) const SECRET_COMMANDS: &[&[u8]] = &[b"$(gh auth token)", b"`gh auth token`"];

/// The most bytes read back on a line to see whether a quote closes one opened there.
const MAX_BACK: usize = 1024;

/// The end of the [`SECRET_COMMANDS`] entry at `at`, if there is one.
pub(super) fn end_at(input: &[u8], at: usize) -> Option<usize> {
    let rest = input.get(at..)?;
    SECRET_COMMANDS.iter().find(|command| rest.starts_with(command)).map(|command| at.saturating_add(command.len()))
}

/// The end of the command at `at` when it is a variable's value before a command to run
/// (`GH_TOKEN=$(gh auth token) gh pr list`).
///
/// The line may also be read as a value that runs to its end, so the rest of it must hold nothing that
/// could be a secret: only words of letters, or of digits, joined by `-`, `_`, `.`, `/`, `,` and `=`,
/// in quotes or not, between `&&` and `|`. A word that mixes letters and digits (`hunter2x`) or names a
/// secret (`--password`) is not plain, and the line is read as before.
pub(super) fn before_plain_words(input: &[u8], at: usize) -> Option<usize> {
    let end = end_at(input, at)?;
    let rest = input.get(end..line_end(input, end))?;
    let plain = |word: &[u8]| {
        word == b"&&"
            || word == b"|"
            || (word.iter().all(|&b| b.is_ascii_alphanumeric() || b"-_./,=\"'".contains(&b))
                && !word
                    .split(|b| !b.is_ascii_alphanumeric())
                    .any(|run| run.iter().any(u8::is_ascii_digit) && run.iter().any(u8::is_ascii_alphabetic))
                && !mentions_secret(word))
    };
    (rest.first().is_some_and(|&b| is_blank(b)) && rest.trim_ascii().split(|&b| is_blank(b)).all(plain)).then_some(end)
}

/// The end of what the shell joins to a value at `start..end` with no blank between, if anything is:
/// `hunter2x` in `"$(gh auth token)"hunter2x`. A quote that closes one opened before `start` on its line
/// (`"--token=$(gh auth token)"`) is not joined, what follows it is. Where that can't be told, it is
/// `end`: the value is a hit then.
pub(super) fn joined(input: &[u8], start: usize, end: usize) -> Option<usize> {
    let quote = get(input, end).filter(|b| QUOTES.contains(b));
    let from = match quote.map(|quote| is_open(input, start, quote)) {
        // Too far into its line to tell: the value alone, so that no two hits of a long line touch.
        Some(None) => return Some(end),
        Some(Some(true)) => end.saturating_add(1),
        Some(Some(false)) | None => end,
    };
    let stop = word_end(input, from);
    (stop > from).then_some(stop)
}

/// Whether a `quote` before `at` on its line is still open, or `None` if the line starts more than
/// [`MAX_BACK`] bytes before.
fn is_open(input: &[u8], at: usize, quote: u8) -> Option<bool> {
    let floor = at.saturating_sub(MAX_BACK);
    let head = input.get(floor..at)?;
    crate::work::add(head.len());
    let line = match head.iter().rposition(|&b| b == b'\n') {
        Some(end) => head.get(end..)?,
        None if floor == 0 => head,
        None => return None,
    };
    Some(line.iter().fold(false, |open, &b| open ^ (b == quote)))
}

/// The end of the shell word that goes on at `from`: at a blank, a line end, an operator or a `\`. A
/// quoted piece is part of it, blanks and all if it closes on its line, and `,`, `]` and `}` are if the word goes on.
fn word_end(input: &[u8], from: usize) -> usize {
    let ends = |b: u8| b.is_ascii_whitespace() || b";&|<>)\\".contains(&b);
    let limit = from.saturating_add(super::MAX_BLANK).min(input.len());
    let mut at = from;
    while at < limit {
        let Some(b) = get(input, at) else { break };
        let next = at.saturating_add(1);
        match b {
            _ if ends(b) => break,
            // The next such value is read on its own, so that hits of one long word don't touch.
            b'=' if end_at(input, next).is_some() => break,
            b',' | b']' | b'}' if get(input, next).is_none_or(|n| ends(n) || QUOTES.contains(&n) || b",]}".contains(&n)) => break,
            _ if QUOTES.contains(&b) => {
                let close = skip(input.get(..limit).unwrap_or(input), next, |c| c != b && c != b'\n');
                if close < limit && get(input, close) == Some(b) {
                    at = close.saturating_add(1);
                } else if get(input, next).is_none_or(ends) {
                    break;
                } else {
                    // Closed on a later line, or cut off: the word goes on in it.
                    at = next;
                }
            }
            _ => at = next,
        }
    }
    at
}

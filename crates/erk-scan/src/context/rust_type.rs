//! The type of a secret-named field or parameter in a one-line Rust declaration:
//! `pub struct Frame { node: u32, token: TokenIndex }`, `pub fn new(token: Option<Secret>) -> Self {`.
//!
//! Two things must hold. The key is a field or a parameter of a `struct` or `fn` that starts its line,
//! and the value is made of well-known types and names in camel case that say they are about a secret.
//! Any other value in the same place stays a hit: one with a digit or a symbol, one that starts in lower
//! case, one with no such word. A literal shaped exactly like such a name (`SecretHunter`) is missed there:
//! nothing in the text tells it from a type.

use std::ops::Range;

use super::{KEY_WORD, PRIMITIVES, SECRET_WORDS, is_blank, is_name, words};

/// The most bytes from the start of a declaration's line to a key in it.
const MAX_BEFORE: usize = 256;
/// The longest type read.
const MAX_TYPE: usize = 64;
/// Types of the standard library that hold a secret or wrap the type of one.
const STD_TYPES: &[&[u8]] = &[b"Arc", b"Box", b"Option", b"Rc", b"String", b"Vec"];
/// The most words in a name in camel case, and the letters in each.
const MAX_WORDS: usize = 4;
const WORD_LETTERS: std::ops::RangeInclusive<usize> = 3..=14;

/// Whether `value` is the type of the field or parameter at `key` of a Rust declaration.
pub(super) fn is_declared(input: &[u8], key: Range<usize>, value: &Range<usize>) -> bool {
    let bytes = |range: Range<usize>| input.get(range).unwrap_or_default();
    // Cheapest first; what comes before the key is read only for a value that is a type.
    bytes(key.end..value.start) == b": "
        && is_name(bytes(key.clone()), false)
        && value.len() <= MAX_TYPE
        && is_type(bytes(value.clone()))
        && ends_a_field(input, value.end)
        && before_key(input, key.start).is_some_and(is_open_declaration)
}

/// `TokenIndex`, `Option<Secret>`, `Arc<Vec<u8>>`.
fn is_type(value: &[u8]) -> bool {
    match value.iter().position(|&b| b == b'<') {
        None => is_type_name(value),
        Some(open) => {
            let (name, rest) = value.split_at(open);
            is_type_name(name) && rest.strip_prefix(b"<").and_then(|r| r.strip_suffix(b">")).is_some_and(is_type)
        }
    }
}

/// A well-known type, or a name in camel case of a few whole words, one of them a secret word.
fn is_type_name(name: &[u8]) -> bool {
    if STD_TYPES.contains(&name) || PRIMITIVES.contains(&name) {
        return true;
    }
    let camel = name.first().is_some_and(u8::is_ascii_uppercase)
        && name.iter().all(u8::is_ascii_alphabetic)
        && !name.windows(2).any(|pair| pair.iter().all(u8::is_ascii_uppercase));
    let words = if camel { words(name) } else { return false };
    words.len() <= MAX_WORDS
        && words.iter().all(|word| word == "id" || WORD_LETTERS.contains(&word.len()))
        && words.iter().any(|word| word == KEY_WORD || SECRET_WORDS.contains(&word.as_str()))
}

/// Whether a field or parameter can end at `end`: before a `,`, a closer or the line end.
fn ends_a_field(input: &[u8], end: usize) -> bool {
    let next = super::get(input, super::skip_blank(input, end));
    next.is_none_or(|b| b",)}\r\n".contains(&b))
}

/// The line up to the key at `key`, if it is at most [`MAX_BEFORE`] bytes.
fn before_key(input: &[u8], key: usize) -> Option<&[u8]> {
    // One byte more, for the line end before it.
    let floor = key.saturating_sub(MAX_BEFORE.saturating_add(1));
    let head = input.get(floor..key)?;
    crate::work::add(head.len());
    match head.iter().rposition(|&b| b == b'\n') {
        Some(end) => head.get(end.saturating_add(1)..),
        None => (floor == 0).then_some(head),
    }
}

/// Whether `head` is a `struct` or `fn` up to one of its fields or parameters, its bracket still open.
fn is_open_declaration(head: &[u8]) -> bool {
    let mut rest = after_visibility(head.trim_ascii_start());
    let open = if let Some(name) = rest.strip_prefix(b"struct ") {
        rest = name;
        b'{'
    } else {
        for word in [b"const ".as_slice(), b"async "] {
            rest = rest.strip_prefix(word).unwrap_or(rest);
        }
        let Some(name) = rest.strip_prefix(b"fn ") else { return false };
        rest = name;
        b'('
    };
    let Some(at) = rest.iter().position(|&b| b == open) else { return false };
    let (name, fields) = rest.split_at(at);
    let name = name.trim_ascii();
    let (name, generics) = name.split_at(name.iter().position(|&b| b == b'<').unwrap_or(name.len()));
    let generic = generics.is_empty() || generics.ends_with(b">");
    generic && is_name(name, false) && starts_a_field(fields.get(1..).unwrap_or_default())
}

/// Whether what follows `fields`, the text after the opening bracket, is the name of a field or a
/// parameter: every bracket opened in it is closed, and only `pub` or `mut` comes after the last comma.
fn starts_a_field(fields: &[u8]) -> bool {
    let mut depth = 0usize;
    for &b in fields {
        match b {
            b'(' | b'[' | b'{' => depth = depth.saturating_add(1),
            b')' | b']' | b'}' => match depth.checked_sub(1) {
                Some(less) => depth = less,
                None => return false,
            },
            // A string or a statement: no list of fields.
            b'"' | b'`' | b';' | b'=' => return false,
            _ => {}
        }
    }
    let last = fields.rsplit(|&b| b == b',').next().unwrap_or_default().trim_ascii_start();
    depth == 0 && matches!(after_visibility(last).trim_ascii_end(), b"" | b"mut")
}

/// `text` after a `pub` or `pub(…)` and the blanks that follow it, or all of it.
fn after_visibility(text: &[u8]) -> &[u8] {
    let Some(rest) = text.strip_prefix(b"pub") else { return text };
    let scoped = rest.strip_prefix(b"(").and_then(|r| r.iter().position(|&b| b == b')').and_then(|p| r.get(p.saturating_add(1)..)));
    let rest = scoped.unwrap_or(rest);
    if rest.first().is_some_and(|&b| is_blank(b)) { rest.trim_ascii_start() } else { text }
}

//! The type of a secret-named field or parameter in a Rust declaration:
//! `pub struct Frame { node: u32, token: TokenIndex }`, `pub fn new(token: Option<Secret>) -> Self {`,
//! or a field on a line of its own in a `struct`.
//!
//! A line that holds only a field, as in an edit of that line alone, needs no declaration when its type
//! can be read as nothing else ([`is_plainly_a_type`]): `token: Uuid,`, `token: u32,` and
//! `token: auth::Token,`.
//! Otherwise two things must hold. The key is a field or a parameter of a `struct` or `fn` that starts its line,
//! or a field on its own line below a `struct … {` with only fields, attributes and comments between
//! ([`StructBodies`]). And the value is made of well-known types and names in camel case that say they
//! are about a secret, after a path of modules or not (`auth::Token`). Any other value in the same place
//! stays a hit: one with a digit or a symbol, one that starts in lower case, one with no such word. A
//! literal shaped exactly like such a name (`SecretHunter`) is missed there: nothing in the text tells it
//! from a type.

use std::ops::Range;

use super::{KEY_WORD, PRIMITIVES, SECRET_WORDS, is_blank, is_name, words};

/// The most bytes from the start of a declaration's line to a key in it.
const MAX_BEFORE: usize = 256;
/// The longest type read.
const MAX_TYPE: usize = 64;
/// Types that hold a secret or wrap the type of one, and whose name does not say so.
const KNOWN_TYPES: &[&[u8]] = &[b"Arc", b"Box", b"Option", b"Rc", b"String", b"Uuid", b"Vec"];
/// The most words in a name in camel case, and the letters in each.
const MAX_WORDS: usize = 4;
const WORD_LETTERS: std::ops::RangeInclusive<usize> = 3..=14;
/// The most modules in the path of a type, and the letters in each word of their names.
const MAX_MODULES: usize = 3;
const MODULE_LETTERS: std::ops::RangeInclusive<usize> = 2..=14;
/// The most bytes from the start of a `struct` to the line of a field in it.
const MAX_BODY: usize = 8 * 1024;
/// Words in lower case that are part of a type.
const TYPE_KEYWORDS: &[&[u8]] = &[b"const", b"dyn", b"impl", b"mut"];

/// Whether `value` is the type of the field or parameter at `key` of a Rust declaration.
pub(super) fn is_declared(input: &[u8], key: Range<usize>, value: &Range<usize>, bodies: &mut StructBodies) -> bool {
    let bytes = |range: Range<usize>| input.get(range).unwrap_or_default();
    let of = bytes(value.clone());
    // A value read to its line end has the `,` after the field.
    let of = of.strip_suffix(b",").unwrap_or(of);
    // Cheapest first; what comes before the key is read only for a value that is a type.
    bytes(key.end..value.start) == b": "
        && is_name(bytes(key.clone()), false)
        && value.len() <= MAX_TYPE
        && is_type(of)
        && before_key(input, key.start).is_some_and(|head| {
            (ends_a_field(input, value.end) && is_open_declaration(head))
                || (after_visibility(head.trim_ascii_start()).is_empty()
                    && ends_a_line(input, value)
                    && (is_plainly_a_type(of) || bodies.hold(input, key.start.saturating_sub(head.len()))))
        })
}

/// The bodies of `struct`s written over several lines, as far as the walk has read them. The lines asked
/// about only grow, and a line is read back over once.
#[derive(Debug, Default)]
pub(super) struct StructBodies {
    /// The last line asked about, by its start, and the start of the `struct` it is a field of.
    last: Option<(usize, Option<usize>)>,
}

impl StructBodies {
    /// Whether the line that starts at `line` is in the body of a `struct` that starts at most
    /// [`MAX_BODY`] bytes before it.
    fn hold(&mut self, input: &[u8], line: usize) -> bool {
        let floor = line.saturating_sub(MAX_BODY);
        let mut at = line;
        let declared = loop {
            if let Some((_, known)) = self.last.filter(|&(last, _)| last == at) {
                break known;
            }
            // Without the `\n` that ends the line above.
            let Some(above) = at.checked_sub(1).and_then(|end| input.get(floor..end)) else { break None };
            let start = match above.iter().rposition(|&b| b == b'\n') {
                Some(end) => floor.saturating_add(end).saturating_add(1),
                None if floor == 0 => 0,
                None => break None,
            };
            let text = above.get(start.saturating_sub(floor)..).unwrap_or_default().trim_ascii();
            crate::work::add(text.len());
            if starts_a_body(text) {
                break Some(start);
            }
            if !is_in_a_body(text) {
                break None;
            }
            at = start;
        };
        self.last = Some((line, declared));
        declared.is_some_and(|start| floor == 0 || start > floor)
    }
}

/// `pub struct Frame<T> {`, with nothing after the bracket.
fn starts_a_body(line: &[u8]) -> bool {
    after_visibility(line).starts_with(b"struct ") && line.ends_with(b"{") && is_open_declaration(line)
}

/// A line between a `struct … {` and one of its fields: a blank one, a comment, an attribute or a field.
fn is_in_a_body(line: &[u8]) -> bool {
    line.is_empty() || line.starts_with(b"//") || (line.starts_with(b"#[") && line.ends_with(b"]")) || is_field(line)
}

/// `pub node: Option<u32>,`, a comment after it or not. The type is read loosely, but a word in it that
/// no type has (`hunter2`) makes the line none.
fn is_field(line: &[u8]) -> bool {
    let line = after_visibility(line);
    let Some(colon) = line.windows(2).position(|pair| pair == b": ") else { return false };
    let (name, rest) = line.split_at(colon);
    let comment = rest.windows(2).position(|pair| pair == b"//").unwrap_or(rest.len());
    let Some(of) = rest.get(2..comment).and_then(|of| of.trim_ascii().strip_suffix(b",")) else { return false };
    is_name(name, false) && !of.is_empty() && has_words_of_types(of)
}

fn has_words_of_types(of: &[u8]) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut at = 0usize;
    while let Some(&b) = of.get(at) {
        let rest = of.get(at..).unwrap_or_default();
        let word = rest.get(..rest.iter().take_while(|&&b| is_word(b)).count()).unwrap_or_default();
        let after = rest.get(word.len()..).unwrap_or_default();
        if word.is_empty() {
            if !b"<>:&'()[], *;+".contains(&b) {
                return false;
            }
            at = at.saturating_add(1);
            continue;
        }
        let lifetime = at.checked_sub(1).and_then(|before| of.get(before)) == Some(&b'\'');
        let known = b.is_ascii_uppercase()
            || lifetime
            || after.starts_with(b"::")
            || word.iter().all(u8::is_ascii_digit)
            || PRIMITIVES.contains(&word)
            || TYPE_KEYWORDS.contains(&word);
        if !known {
            return false;
        }
        at = at.saturating_add(word.len());
    }
    true
}

/// Whether nothing but a `,` and a `//` comment follows `value` on its line.
fn ends_a_line(input: &[u8], value: &Range<usize>) -> bool {
    let comma = super::get(input, value.end) == Some(b',');
    let end = super::skip_blank(input, value.end.saturating_add(usize::from(comma)));
    let rest = input.get(end..).unwrap_or_default();
    rest.is_empty() || [b"\n".as_slice(), b"\r\n", b"//"].iter().any(|stop| rest.starts_with(stop))
}

/// `TokenIndex`, `auth::Token`, `Option<Secret>`, `Arc<Vec<u8>>`.
fn is_type(value: &[u8]) -> bool {
    match value.iter().position(|&b| b == b'<') {
        None => is_type_path(value),
        Some(open) => {
            let (name, rest) = value.split_at(open);
            is_type_path(name) && rest.strip_prefix(b"<").and_then(|r| r.strip_suffix(b">")).is_some_and(is_type)
        }
    }
}

/// Whether `of`, which [`is_type`], needs no declaration around it to be one: a well-known type, a primitive,
/// a path or a generic. A name alone (`SecretToken`) could be a literal.
fn is_plainly_a_type(of: &[u8]) -> bool {
    KNOWN_TYPES.contains(&of) || PRIMITIVES.contains(&of) || of.iter().any(|&b| b == b':' || b == b'<')
}

/// The name of a type, after the modules it is in or not: `Token`, `auth::Token`, `crate::auth::Token`.
fn is_type_path(path: &[u8]) -> bool {
    let start = path.iter().rposition(|&b| b == b':').map_or(0, |colon| colon.saturating_add(1));
    let (modules, name) = path.split_at(start);
    let is_module = |module: &[u8]| {
        module.split(|&b| b == b'_').all(|word| MODULE_LETTERS.contains(&word.len()) && word.iter().all(u8::is_ascii_lowercase))
    };
    let in_modules = modules.is_empty()
        || modules
            .strip_suffix(b"::")
            .and_then(|names| std::str::from_utf8(names).ok())
            .is_some_and(|names| names.split("::").count() <= MAX_MODULES && names.split("::").all(|module| is_module(module.as_bytes())));
    in_modules && is_type_name(name)
}

/// A well-known type, or a name in camel case of a few whole words, one of them a secret word.
fn is_type_name(name: &[u8]) -> bool {
    if KNOWN_TYPES.contains(&name) || PRIMITIVES.contains(&name) {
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

//! A name and its value where they are not `name: value` in one text: the value of a field a caller
//! parsed out of a document ([`Field`]), the strings of a list (`"tokens": ["…"]`), and an object that
//! holds the two as members (`{"name": "DB_PASSWORD", "value": "…"}`). Which names give a secret away
//! is decided by [`key_info`] and [`header_kind`], as for any other context.
//!
//! The text half reads the same shapes in JSON text, with its quotes plain or escaped once
//! ([`Quote`]). It reads a bounded stretch around a name, so a scan stays linear and a stream finds
//! what a whole scan finds; a caller with the parsed document has no such bounds.

use std::ops::Range;

use super::{
    HeaderKind, ID_TOKEN, Interp, KeyInfo, MAX_BLANK, MAX_QUOTED, QUOTES, accept, before, escaped_quoted, generic_end, get, header_kind,
    is_id_token_access, is_key_byte, key_info, line_end, quoted, skip_blank, skip_bounded, trim_end,
};

/// Members whose string names the value beside it.
const NAME_MEMBERS: &[&str] = &["Key", "Name", "key", "name"];
/// Members that hold the value a [`NAME_MEMBERS`] member names.
const VALUE_MEMBERS: &[&str] = &["Value", "value"];
/// In text, the most bytes between a name and the member that holds its value.
const MAX_BETWEEN: usize = 1024;
/// In text, the most levels of a list or object that is passed over before a header's value.
const MAX_NESTED: usize = 4;
/// The shortest string of a list that is a secret.
const MIN_LISTED: usize = 6;
/// The fewest digits of a number under a `token` key that is a secret: a one-time code has six.
const MIN_NUMBER_TOKEN: usize = 6;

/// What the name of a field says about its value, for a caller that parsed a document and scans its
/// values one by one with [`Scanner::scan_field`](crate::Scanner::scan_field).
///
/// It holds no byte of the name. Which names count is decided by the detectors' own lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Field {
    /// The whole value is a secret.
    secret: bool,
    /// Each string of a list is one: the name is a plural.
    plural: bool,
    /// The name ends in `token`, so a short number is a count.
    token: bool,
    /// The name is that of a workflow's permission, which is set to a word ([`is_id_token_access`]).
    id_token: bool,
    /// The value is an element of the field's list.
    listed: bool,
    /// The name is a member beside the value: only a string is read then, as in text.
    beside: bool,
    /// The value is somewhere under a cookie header, so a session cookie in it is one of that header's.
    in_cookie: bool,
    /// The name is that of an HTTP header.
    pub(super) header: Option<HeaderKind>,
}

impl Field {
    /// A value with no name, or with one that says nothing.
    pub const NONE: Self =
        Self { secret: false, plural: false, token: false, id_token: false, listed: false, beside: false, in_cookie: false, header: None };

    /// The field `key` of an object. `sibling` gives the string another member of the object holds: a
    /// member `value` is named by the member `name` or `key` beside it.
    pub fn of<'a>(key: &str, sibling: impl Fn(&str) -> Option<&'a str>) -> Self {
        let own = Self::named(key);
        if own != Self::NONE || !VALUE_MEMBERS.contains(&key) {
            return own;
        }
        NAME_MEMBERS
            .iter()
            .filter_map(|member| sibling(member))
            .map(Self::named)
            .find(|field| *field != Self::NONE)
            .map_or(own, |field| Self { beside: true, ..field })
    }

    /// The field `key` of the object this field's value is: [`Self::of`], and a member `value` that no
    /// `name` or `key` beside it names is the header's when this field is a header (`"cookie": {"value": "…"}`).
    /// Under a cookie header every member is (`"cookie": {"raw": "sid=…"}`).
    #[must_use]
    pub fn member<'a>(self, key: &str, sibling: impl Fn(&str) -> Option<&'a str>) -> Self {
        let own = Self::of(key, sibling);
        if self.holds(HeaderKind::Cookie) {
            Self { in_cookie: true, ..own }
        } else if own == Self::NONE && self.header.is_some() && VALUE_MEMBERS.contains(&key) {
            Self { header: self.header, beside: true, ..Self::NONE }
        } else {
            own
        }
    }

    /// Whether the value is read as that of a header of family `kind`.
    pub(super) fn holds(self, kind: HeaderKind) -> bool {
        self.header == Some(kind) || (self.in_cookie && kind == HeaderKind::Cookie)
    }

    /// The field called `name`.
    pub fn named(name: &str) -> Self {
        let name = name.as_bytes();
        if !name.iter().all(|&b| is_key_byte(b)) {
            return Self::NONE;
        }
        let KeyInfo { secret, plural, token, .. } = key_info(name).unwrap_or_default();
        Self {
            secret,
            plural,
            token,
            id_token: name == ID_TOKEN,
            listed: false,
            beside: false,
            in_cookie: false,
            header: header_kind(name),
        }
    }

    /// What the name says about each element of the list the value is: nothing when the name is a member
    /// beside it.
    #[must_use]
    pub fn element(self) -> Self {
        if self.beside { Self { in_cookie: self.in_cookie, ..Self::NONE } } else { Self { listed: self != Self::NONE, ..self } }
    }

    /// Whether a number under this field, written `number`, is to be scanned as its text: every one under
    /// a secret name or a header's, but no count under a `token` one, none in a list and none that a
    /// member beside it names.
    pub fn reads_number(self, number: &str) -> bool {
        let count = self.token && is_count(number.as_bytes());
        !self.listed && !self.beside && (self.header.is_some() || (self.secret && !count))
    }

    /// Whether the name may make `value`, or a part of it, a secret.
    pub(crate) fn names_secret(self, value: &[u8]) -> bool {
        self.header.is_some() || self.in_cookie || self.whole_value(value).is_some()
    }

    /// The whole of `input` if it is a secret by this field's name.
    pub(super) fn whole_value(self, input: &[u8]) -> Option<Range<usize>> {
        if self.id_token && is_id_token_access(ID_TOKEN, input) {
            return None;
        }
        let range = 0..input.len();
        let named = if self.listed { (self.secret || self.plural) && is_listed_secret(input, &range, false) } else { self.secret };
        if named { accept(input, range, Interp::Literal) } else { None }
    }
}

/// A JSON number.
fn is_number(value: &[u8]) -> bool {
    value.first().is_some_and(|&b| b.is_ascii_digit() || b == b'-')
        && std::str::from_utf8(value).is_ok_and(|number| number.parse::<f64>().is_ok())
}

/// The JSON number at `at`, if one is there and ends there. It reads no byte past the number, as the scan
/// resumes before it.
pub(super) fn number_at(input: &[u8], at: usize) -> Option<Range<usize>> {
    let end = skip_bounded(input, at, MAX_QUOTED, |b| b.is_ascii_digit() || b"+-.eE".contains(&b));
    let ends = get(input, end).is_none_or(|b| b.is_ascii_whitespace() || b",;&}]\\\"'`".contains(&b));
    (ends && end.saturating_sub(at) < MAX_QUOTED && input.get(at..end).is_some_and(is_number)).then_some(at..end)
}

/// A number that counts or measures rather than being a token: any but a run of
/// [`MIN_NUMBER_TOKEN`] digits or more.
pub(super) fn is_count(value: &[u8]) -> bool {
    is_number(value) && (value.len() < MIN_NUMBER_TOKEN || !value.iter().all(u8::is_ascii_digit))
}

/// Whether the string at `range`, an element of a list under a secret name, is a secret. Such a list
/// holds words as often as secrets (`"password": ["is too short"]`, `"secrets": ["DB_PASSWORD"]`,
/// `"tokens": ["the", "cat"]`), so an element needs [`MIN_LISTED`] bytes, a digit and no blank. In a
/// `raw` string the escapes are read as what they stand for.
pub(super) fn is_listed_secret(input: &[u8], range: &Range<usize>, raw: bool) -> bool {
    let value = input.get(range.clone()).unwrap_or_default();
    let (mut at, mut len, mut digit) = (0usize, 0usize, false);
    while let Some(&b) = value.get(at) {
        at = at.saturating_add(1);
        let mut blank = b.is_ascii_whitespace();
        if raw && b == b'\\' {
            while value.get(at) == Some(&b'\\') {
                at = at.saturating_add(1);
            }
            blank = matches!(value.get(at), Some(b'n' | b'r' | b't'));
            at = at.saturating_add(if value.get(at) == Some(&b'u') { 5 } else { 1 });
        } else {
            digit |= b.is_ascii_digit();
        }
        if blank {
            return false;
        }
        len = len.saturating_add(1);
    }
    digit && len >= MIN_LISTED && accept(input, range.clone(), Interp::Literal).is_some()
}

/// How the quotes of the JSON a name is in are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Quote {
    /// `"`, or `'` in a Python or JS literal.
    Plain,
    /// `\"`: JSON inside a JSON string.
    Escaped,
}

impl Quote {
    /// The quotes around the word at `word`, if it has them.
    pub(super) fn around(input: &[u8], word: Range<usize>) -> Option<Self> {
        let quote = before(input, word.start).filter(|q| QUOTES.contains(q))?;
        if get(input, word.end) == Some(quote) {
            return Some(Self::Plain);
        }
        let escaped = word.start.checked_sub(2).and_then(|at| input.get(at..word.start)) == Some(b"\\\"")
            && input.get(word.end..word.end.saturating_add(2)) == Some(b"\\\"");
        escaped.then_some(Self::Escaped)
    }

    fn len(self) -> usize {
        match self {
            Self::Plain => 1,
            Self::Escaped => 2,
        }
    }

    /// The string whose opening quote is at `at`: the range inside its quotes, where it ends, and whether
    /// it is closed. One that is cut off runs to its line end.
    fn string(self, input: &[u8], at: usize) -> Option<(Range<usize>, usize, bool)> {
        let first = at.saturating_add(self.len());
        let string = match self {
            Self::Plain if matches!(get(input, at), Some(b'"' | b'\'')) => quoted(input, at, super::Escape::Backslash, false),
            Self::Escaped if input.get(at..first) == Some(b"\\\"") => escaped_quoted(input, first),
            _ => return None,
        };
        if string.closed {
            return Some((string.inner, string.end, true));
        }
        let end = line_end(input, first);
        Some((trim_end(input, first..end), end, false))
    }

    /// Past the blanks and line ends at `at`, which inside a string are escapes.
    fn skip_space(self, input: &[u8], at: usize) -> usize {
        let limit = at.saturating_add(MAX_BLANK);
        let mut at = at;
        loop {
            at = skip_bounded(input, at, limit.saturating_sub(at), |b| b.is_ascii_whitespace());
            let next = at.saturating_add(1);
            if at >= limit || self == Self::Plain || get(input, at) != Some(b'\\') || !matches!(get(input, next), Some(b'n' | b'r' | b't'))
            {
                return at;
            }
            at = next.saturating_add(1);
        }
    }

    /// The start of the blanks and line ends that end just before `at`.
    fn space_before(self, input: &[u8], at: usize) -> usize {
        let floor = at.saturating_sub(MAX_BLANK);
        let mut at = at;
        while at > floor {
            let escape = at.checked_sub(2).and_then(|start| input.get(start..at));
            if before(input, at).is_some_and(|b| b.is_ascii_whitespace()) {
                at = at.saturating_sub(1);
            } else if self == Self::Escaped && matches!(escape, Some(b"\\n" | b"\\r" | b"\\t")) {
                at = at.saturating_sub(2);
            } else {
                break;
            }
        }
        at
    }

    /// Past `byte`, with blanks around it, at `at`.
    fn past(self, input: &[u8], at: usize, byte: u8) -> Option<usize> {
        let at = self.skip_space(input, at);
        (get(input, at) == Some(byte)).then(|| self.skip_space(input, at.saturating_add(1)))
    }

    /// Before `byte`, with blanks around it, that ends just before `at`.
    fn back_past(self, input: &[u8], at: usize, byte: u8) -> Option<usize> {
        let at = self.space_before(input, at);
        (before(input, at) == Some(byte)).then(|| self.space_before(input, at.saturating_sub(1)))
    }

    /// Where the string that ends just before `end`, its closing quote included, starts: the range inside
    /// its quotes. A quote is one of this string's by the backslashes before it.
    fn string_before(self, input: &[u8], end: usize) -> Option<Range<usize>> {
        let quote = before(input, end).filter(|q| matches!(q, b'"' | b'\''))?;
        let floor = end.saturating_sub(MAX_QUOTED.saturating_add(self.len().saturating_mul(2)));
        let own = |at: usize| {
            let run = input.get(floor..at).unwrap_or_default().iter().rev().take_while(|&&b| b == b'\\').count();
            crate::work::add(run);
            match self {
                Self::Plain => run % 2 == 0,
                Self::Escaped => run % 4 == 1,
            }
        };
        let close = end.saturating_sub(1);
        if !own(close) {
            return None;
        }
        let mut at = close;
        while at > floor {
            at = at.saturating_sub(1);
            if get(input, at) == Some(quote) && own(at) {
                return Some(at.saturating_add(1)..close.saturating_sub(self.len().saturating_sub(1)));
            }
        }
        None
    }

    /// Where the member whose value starts at `at` starts, if it is called one of `names`.
    fn member_before(self, input: &[u8], at: usize, names: &[&str]) -> Option<usize> {
        let end = self.back_past(input, at, b':')?;
        let word_end = end.checked_sub(self.len())?;
        names.iter().find_map(|name| {
            let start = word_end.checked_sub(name.len())?;
            let named = input.get(start..word_end) == Some(name.as_bytes()) && Self::around(input, start..word_end) == Some(self);
            if named { start.checked_sub(self.len()) } else { None }
        })
    }
}

/// The value of the quoted header name whose word ends at `end`, but for a list or an object: a string, a
/// number, or without escaped quotes any run that ends where a member of JSON does.
pub(super) fn member_value(input: &[u8], end: usize, quote: Quote) -> Option<Range<usize>> {
    let value = quote.past(input, end.saturating_add(quote.len()), b':')?;
    if let Some((inner, _, _)) = quote.string(input, value) {
        return (inner.len() < MAX_QUOTED).then_some(inner);
    }
    if quote == Quote::Escaped {
        return number_at(input, value);
    }
    // Up to the next quote only, where the next quoted name may start: each of many would read on again.
    let near = skip_bounded(input, value, MAX_QUOTED, |b| !b"\r\n\"'`\\".contains(&b));
    let end = generic_end(input.get(..near).unwrap_or_default(), value);
    let ends = get(input, skip_blank(input, end)).is_none_or(|b| b"\r\n,}]".contains(&b));
    (end > value && ends).then_some(value..end)
}

/// The `[` of the list that is the value of the quoted key whose word ends at `end`.
pub(super) fn list_after(input: &[u8], end: usize, quote: Quote) -> Option<usize> {
    let value = quote.past(input, end.saturating_add(quote.len()), b':')?;
    (get(input, value) == Some(b'[')).then_some(value)
}

/// The `[` or `{` of the list or object that is the value of the quoted header name whose word ends at `end`.
pub(super) fn container_after(input: &[u8], end: usize, quote: Quote) -> Option<usize> {
    let value = quote.past(input, end.saturating_add(quote.len()), b':')?;
    (matches!(get(input, value), Some(b'[' | b'{')) && !super::starts_template(input, value)).then_some(value)
}

/// The values of a header whose list or object is at `open`: the strings of the list, and the strings of
/// the [`VALUE_MEMBERS`] members of the object or of each object in the list, unless a [`NAME_MEMBERS`]
/// member of that object names them. A list or an object in an object is passed over if it has at most
/// [`MAX_BETWEEN`] bytes, and ends the look otherwise. A string that does not end within [`MAX_QUOTED`]
/// bytes of `open` is not read: a cookie may be at its end, and a stream keeps no more than that before it.
pub(super) fn header_values(input: &[u8], open: usize, quote: Quote) -> Vec<Range<usize>> {
    let limit = open.saturating_add(MAX_QUOTED);
    let mut values: Vec<Range<usize>> = Vec::new();
    let mut lists = 0usize;
    // In an object: how many values were found before it, and whether a member of it names its values.
    let mut object: Option<(usize, bool)> = None;
    let mut at = open;
    loop {
        at = quote.skip_space(input, at);
        if at >= limit {
            break;
        }
        if let Some((inner, end, closed)) = quote.string(input, at) {
            at = quote.skip_space(input, end);
            let Some((_, named)) = object.as_mut() else {
                if inner.end < limit {
                    values.push(inner);
                }
                if !closed || !matches!(get(input, at), Some(b',' | b']')) {
                    break;
                }
                continue;
            };
            let Some(member) = quote.past(input, at, b':').filter(|_| closed) else { break };
            let is_in = |names: &[&str]| names.iter().any(|name| input.get(inner.clone()) == Some(name.as_bytes()));
            if let Some((string, end, closed)) = quote.string(input, member) {
                if is_in(VALUE_MEMBERS) && string.end < limit {
                    values.push(string);
                } else if is_in(NAME_MEMBERS) {
                    let name = input.get(string).and_then(|name| std::str::from_utf8(name).ok());
                    *named |= name.is_some_and(|name| Field::named(name) != Field::NONE);
                }
                at = end;
                if !closed {
                    break;
                }
            } else if let Some(end) = past_container(input, member, quote) {
                at = end;
            } else {
                at = skip_bounded(input, member, MAX_BETWEEN, |b| is_key_byte(b) || b == b'+');
                if at == member {
                    break;
                }
            }
            continue;
        }
        match (get(input, at), object) {
            (Some(b'['), None) => lists = lists.saturating_add(1),
            (Some(b']'), None) => lists = lists.saturating_sub(1),
            (Some(b'{'), None) => object = Some((values.len(), false)),
            (Some(b'}'), Some((before, named))) => {
                if named {
                    values.truncate(before);
                }
                object = None;
            }
            (Some(b','), _) => {}
            (Some(b), None) if is_key_byte(b) || b == b'+' => {}
            _ => break,
        }
        at = at.saturating_add(1);
        if lists == 0 && object.is_none() {
            break;
        }
    }
    if let Some((before, true)) = object {
        values.truncate(before);
    }
    values
}

/// Calls `found` with every string of the list or object at `open`, those nested in it included, but no name
/// of a member, and gives where the last one read ends. A string that does not end within [`MAX_QUOTED`] bytes of `open` ends the
/// look, as does another quote or a backslash outside a string; code between the strings is passed over. A list or object
/// under a cookie header's name in it counts its own [`MAX_QUOTED`] bytes: a stream may see only that one.
pub(super) fn strings_in(input: &[u8], open: usize, quote: Quote, mut found: impl FnMut(Range<usize>)) -> usize {
    let mut depth = 0usize;
    let mut limit = open.saturating_add(MAX_QUOTED);
    // The cookie headers' lists and objects around the one `limit` is for: how deep that is, and their limit.
    let mut outer: Vec<(usize, usize)> = Vec::new();
    let (mut at, mut resume) = (open, open);
    loop {
        at = quote.skip_space(input, at);
        if at >= limit {
            break;
        }
        if let Some((inner, end, closed)) = quote.string(input, at) {
            if inner.end >= limit {
                break;
            }
            resume = end;
            if let Some(member) = quote.past(input, end, b':').filter(|_| closed) {
                let is_cookie = input.get(inner.clone()).and_then(header_kind) == Some(HeaderKind::Cookie);
                if let Some(open) = container_after(input, inner.end, quote).filter(|_| is_cookie) {
                    outer.push((depth, limit));
                    limit = open.saturating_add(MAX_QUOTED);
                }
                at = member;
                continue;
            }
            found(inner);
            if !closed {
                break;
            }
            at = end;
            continue;
        }
        match get(input, at) {
            Some(b'[' | b'{') => depth = depth.saturating_add(1),
            Some(b']' | b'}') => {
                depth = depth.saturating_sub(1);
                if let Some((_, around)) = outer.pop_if(|(outside, _)| *outside >= depth) {
                    limit = around;
                }
            }
            // The end of the string the JSON is in, one that is escaped once more, or a header's name in
            // quotes that are not read here, which would read what follows again.
            None | Some(b'"' | b'`' | b'\\') => break,
            Some(_) => {}
        }
        at = at.saturating_add(1);
        // Go writes the type of a list before it: `[]string{"…"}`.
        if depth == 0 && get(input, skip_bounded(input, at, MAX_BLANK, is_key_byte)) != Some(b'{') {
            break;
        }
    }
    resume
}

/// Past the list or object at `at`, if it has at most [`MAX_BETWEEN`] bytes and [`MAX_NESTED`] levels.
fn past_container(input: &[u8], at: usize, quote: Quote) -> Option<usize> {
    let near = input.get(..at.saturating_add(MAX_BETWEEN).min(input.len()))?;
    let mut closers = Vec::new();
    let mut at = at;
    loop {
        at = quote.skip_space(near, at);
        if let Some((_, end, closed)) = quote.string(near, at).filter(|_| !closers.is_empty()) {
            if !closed {
                return None;
            }
            at = end;
            continue;
        }
        match get(near, at)? {
            // Deeper, each header in a chain of them would read those in it again.
            b'[' | b'{' if closers.len() >= MAX_NESTED => return None,
            b'[' => closers.push(b']'),
            b'{' => closers.push(b'}'),
            b if closers.last() == Some(&b) => {
                closers.pop();
            }
            b if !closers.is_empty() && (is_key_byte(b) || b",:+".contains(&b)) => {}
            _ => return None,
        }
        at = at.saturating_add(1);
        if closers.is_empty() {
            return Some(at);
        }
    }
}

/// The strings of the list whose `[` is at `open`, those of the lists in it included, up to an object
/// or anything else that is no string, number or word. A string that starts [`MAX_QUOTED`] bytes or
/// more after the `[` is not read, nor is one that long.
pub(super) fn list_strings(input: &[u8], open: usize, quote: Quote) -> Vec<Range<usize>> {
    let limit = open.saturating_add(MAX_QUOTED);
    let mut strings = Vec::new();
    let mut depth = 1usize;
    let mut at = open.saturating_add(1);
    while depth > 0 {
        at = quote.skip_space(input, at);
        if at >= limit {
            break;
        }
        if let Some((inner, end, closed)) = quote.string(input, at) {
            if inner.len() < MAX_QUOTED {
                strings.push(inner);
            }
            at = quote.skip_space(input, end);
            // A string before anything else is no element: `["a": …`.
            if !closed || !matches!(get(input, at), Some(b',' | b']')) {
                break;
            }
            continue;
        }
        match get(input, at) {
            Some(b'[') => depth = depth.saturating_add(1),
            Some(b']') => depth = depth.saturating_sub(1),
            Some(b',') => {}
            Some(b) if is_key_byte(b) => {}
            _ => break,
        }
        at = at.saturating_add(1);
    }
    strings
}

/// The string that is the value of the name at `name`, in an object that holds the two as members:
/// `{"name": "DB_PASSWORD", "value": "…"}`. The value may come after the name, with strings, numbers and
/// words of at most [`MAX_BETWEEN`] bytes in all between, or right before it.
pub(super) fn paired_value(input: &[u8], name: Range<usize>, quote: Quote) -> Option<Range<usize>> {
    let member = quote.member_before(input, name.start.checked_sub(quote.len())?, NAME_MEMBERS)?;
    let after = name.end.saturating_add(quote.len());
    let value = value_after(input, after, quote).or_else(|| {
        let string = quote.string_before(input, quote.back_past(input, member, b',')?)?;
        quote.member_before(input, string.start.checked_sub(quote.len())?, VALUE_MEMBERS).map(|_| string)
    })?;
    (value.len() < MAX_QUOTED).then_some(value)
}

/// The string of the [`VALUE_MEMBERS`] member that follows in the object, whose last value ends at `at`.
fn value_after(input: &[u8], at: usize, quote: Quote) -> Option<Range<usize>> {
    let near = input.get(..at.saturating_add(MAX_BETWEEN).min(input.len()))?;
    let mut at = at;
    loop {
        let (key, end, closed) = quote.string(near, quote.past(near, at, b',')?)?;
        let value = quote.past(near, end, b':')?;
        if closed && VALUE_MEMBERS.iter().any(|member| near.get(key.clone()) == Some(member.as_bytes())) {
            return quote.string(input, value).map(|(inner, _, _)| inner);
        }
        at = match quote.string(near, value) {
            Some((_, end, true)) => end,
            Some(_) => return None,
            None => skip_bounded(near, value, MAX_BETWEEN, is_key_byte),
        };
    }
}

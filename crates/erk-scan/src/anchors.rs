//! One search of a text for the literals the detectors start from: the prefix of every provider key
//! format, `://`, and a piece of every secret-like key and header name.
//!
//! A detector finds nothing in a text without its literal, and most texts hold few of them. So the
//! detectors of a pass share one walk of the text ([`Anchors`], in [`Pass`](crate::detect::Pass)),
//! which tells each where its literals are.
//!
//! The walk keeps the low five bits of the last three bytes, which are the same for a letter in
//! either case, and looks them up in a table of 32,768 entries: which classes of literals have those
//! three bytes. Only where a class does are its literals compared, so what the table says too often
//! costs time and never changes a result. A literal is missed only if it is not in the table, so
//! [`Table::new`] puts every one there, and the tests compare the walk with a plain search.

use std::ops::ControlFlow;
use std::sync::OnceLock;

/// What a literal is for; a set of them is an or of their bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Class(u8);

impl Class {
    /// A literal that one detector looks for: a key's prefix. Compared as written.
    pub(crate) const PREFIX: Self = Self(1);
    /// `://`.
    pub(crate) const URL: Self = Self(2);
    /// [`SECRET_HINTS`], in any case.
    pub(crate) const SECRET: Self = Self(4);
    /// [`HEADER_HINTS`], in any case.
    pub(crate) const HEADER: Self = Self(8);

    const ALL: Self = Self(15);

    fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Every key whose value may be a secret holds one of these, in any case.
pub(crate) const SECRET_HINTS: &[&[u8]] = &[b"pass", b"pwd", b"secret", b"token", b"key"];

/// Every name of a credential header holds one of these, in any case (`context`'s tests check it).
pub(crate) const HEADER_HINTS: &[&[u8]] = &[b"-key", b"-token", b"authorization", b"cookie"];

/// The bytes of a literal the table is looked up by.
const GRAM: usize = 3;
const TABLE_LEN: usize = 1 << 15;
const TABLE_MASK: usize = TABLE_LEN - 1;

struct Literal {
    bytes: &'static [u8],
    class: Class,
    /// Where in `bytes` the three bytes it is looked up by start.
    gram: usize,
}

impl Literal {
    fn is_at(&self, input: &[u8], at: usize) -> bool {
        let Some(found) = at.checked_add(self.bytes.len()).and_then(|end| input.get(at..end)) else { return false };
        if self.class == Class::PREFIX { found == self.bytes } else { found.eq_ignore_ascii_case(self.bytes) }
    }
}

struct Table {
    /// The classes of the literals with these three bytes.
    classes: Box<[u8; TABLE_LEN]>,
    /// The index in `literals` of each literal by the slot of its three bytes, sorted.
    slots: Vec<(usize, usize)>,
    literals: Vec<Literal>,
}

/// The slot of the bytes before, and then `byte`.
fn push(slot: usize, byte: u8) -> usize {
    ((slot << 5) | usize::from(byte & 31)) & TABLE_MASK
}

fn slot_of(gram: &[u8]) -> usize {
    gram.iter().fold(0, |slot, &b| push(slot, b))
}

/// Where in `literal` the three bytes to look it up by start: past what many texts hold a lot of, a
/// line of dashes and `https://`.
fn gram_of(literal: &[u8]) -> usize {
    let common = [b"-----".as_slice(), b"https://"].iter().find(|c| literal.starts_with(c)).map_or(0, |c| c.len());
    if literal.len() >= common.saturating_add(GRAM) { common } else { 0 }
}

impl Table {
    /// The table of `prefixes`, each with the bytes that may follow it, and of the other classes.
    fn new(prefixes: impl Iterator<Item = (&'static [u8], &'static [u8])>) -> Self {
        let classes = vec![0; TABLE_LEN].into_boxed_slice().try_into().expect("as long as the table");
        let mut table = Self { classes, slots: Vec::new(), literals: Vec::new() };
        for (prefix, body) in prefixes {
            if !table.literals.iter().any(|l| l.bytes == prefix) {
                table.add(prefix, Class::PREFIX, body);
            }
        }
        table.add(b"://", Class::URL, b"");
        for hint in SECRET_HINTS {
            table.add(hint, Class::SECRET, b"");
        }
        for hint in HEADER_HINTS {
            table.add(hint, Class::HEADER, b"");
        }
        table.slots.sort_unstable();
        table.slots.dedup();
        table
    }

    /// Adds a literal; one of two bytes (`SK`) is looked up by them and each byte of `body`, those a
    /// key goes on with.
    fn add(&mut self, bytes: &'static [u8], class: Class, body: &[u8]) {
        let gram = gram_of(bytes);
        let index = self.literals.len();
        self.literals.push(Literal { bytes, class, gram });
        let whole = bytes.get(gram..gram.saturating_add(GRAM));
        assert!(whole.is_some() || (bytes.len() == 2 && !body.is_empty()), "a literal of three bytes, or of two and a body");
        let mut slots: Vec<usize> = match whole {
            Some(gram) => vec![slot_of(gram)],
            None => body.iter().map(|&b| push(slot_of(bytes), b)).collect(),
        };
        for slot in slots.drain(..) {
            if let Some(classes) = self.classes.get_mut(slot) {
                *classes |= class.0;
            }
            self.slots.push((slot, index));
        }
    }

    /// Calls `found` with each literal of `wanted` that starts at or after `from` and where it does,
    /// in the order of where they are looked up, which is the order they start in for one literal and
    /// for the literals of any class but [`Class::PREFIX`]. It gives the classes to go on with.
    fn walk(&self, input: &[u8], from: usize, mut wanted: Class, mut found: impl FnMut(usize, usize) -> ControlFlow<(), Class>) {
        let rest = input.get(from..).unwrap_or_default();
        let Some((head, tail)) = rest.split_at_checked(GRAM.saturating_sub(1)) else { return };
        let mut slot = slot_of(head);
        for (offset, &b) in tail.iter().enumerate() {
            slot = push(slot, b);
            let classes = Class(self.classes[slot & TABLE_MASK]);
            if !classes.meets(wanted) {
                continue;
            }
            let first = self.slots.partition_point(|&(s, _)| s < slot);
            for &(_, index) in self.slots.get(first..).unwrap_or_default().iter().take_while(|&&(s, _)| s == slot) {
                let Some(literal) = self.literals.get(index).filter(|l| l.class.meets(wanted)) else { continue };
                // `offset` is that of the gram in `rest`: the two bytes of `head` come before `b`.
                let Some(at) = offset.checked_sub(literal.gram).map(|at| from.saturating_add(at)) else { continue };
                if literal.is_at(input, at) {
                    match found(index, at) {
                        ControlFlow::Continue(classes) => wanted = classes,
                        ControlFlow::Break(()) => {
                            crate::work::add(offset);
                            return;
                        }
                    }
                }
            }
        }
        crate::work::add(rest.len());
    }
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| Table::new(crate::formats::prefixes().into_iter()))
}

/// The number of a prefix of [`crate::formats::prefixes`], to ask [`Anchors::next_prefix`] about.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PrefixId(usize);

impl PrefixId {
    pub(crate) fn of(prefix: &[u8]) -> Self {
        let index = table().literals.iter().position(|l| l.class == Class::PREFIX && l.bytes == prefix);
        Self(index.expect("every detector's prefix is in `formats::prefixes`"))
    }
}

/// The most places remembered of one prefix or class, 64 KiB of them, so a text full of them takes no
/// more memory than that; past them a detector searches on its own.
const MAX_STARTS: usize = 8192;

/// Where a prefix, or any literal of a class, starts, in order.
#[derive(Clone, Debug, Default)]
struct Starts {
    at: Vec<usize>,
    /// True if there may be more after the last of `at`.
    cut: bool,
}

impl Starts {
    fn add(&mut self, at: usize) {
        if self.at.len() < MAX_STARTS {
            self.at.push(at);
        } else {
            self.cut = true;
        }
    }

    /// The first at or after `from`; `search` finds the first at or after a place, for those not
    /// remembered.
    fn next(&self, from: usize, search: impl FnOnce(usize) -> Option<usize>) -> Option<usize> {
        let index = self.at.partition_point(|&at| at < from);
        match self.at.get(index) {
            Some(&at) => Some(at),
            None if self.cut => search(from.max(self.at.last().map_or(0, |last| last.saturating_add(1)))),
            None => None,
        }
    }
}

/// Where each prefix, and the literals of each other class, are in one text.
#[derive(Debug)]
pub(crate) struct Anchors {
    /// The text the walk read, by address and length (as [`Walk`](crate::context::Walk) does).
    text: (usize, usize),
    /// By the index of the literal; only those of [`Class::PREFIX`] have any.
    prefixes: Vec<Starts>,
    url: Starts,
    secret: Starts,
    header: Starts,
}

impl Anchors {
    pub(crate) fn of(input: &[u8]) -> Self {
        let table = table();
        let mut anchors = Self {
            text: (input.as_ptr() as usize, input.len()),
            prefixes: vec![Starts::default(); table.literals.len()],
            url: Starts::default(),
            secret: Starts::default(),
            header: Starts::default(),
        };
        let mut wanted = Class::ALL;
        table.walk(input, 0, wanted, |index, at| {
            let class = table.literals.get(index).map_or(Class::PREFIX, |l| l.class);
            let starts = match class {
                Class::URL => &mut anchors.url,
                Class::SECRET => &mut anchors.secret,
                Class::HEADER => &mut anchors.header,
                _ => match anchors.prefixes.get_mut(index) {
                    Some(starts) => starts,
                    None => return ControlFlow::Continue(wanted),
                },
            };
            starts.add(at);
            // No more of the class is remembered; each prefix has its own places.
            if starts.cut && class != Class::PREFIX {
                wanted = wanted.without(class);
            }
            ControlFlow::Continue(wanted)
        });
        anchors
    }

    /// True if these are the anchors of `input`.
    pub(crate) fn serves(&self, input: &[u8]) -> bool {
        self.text == (input.as_ptr() as usize, input.len())
    }

    /// Whether `prefix` is in the text.
    pub(crate) fn has_prefix(&self, prefix: PrefixId) -> bool {
        self.prefixes.get(prefix.0).is_some_and(|starts| !starts.at.is_empty())
    }

    /// Where `prefix` first starts at or after `from` in `input`, the text these are of. One of two
    /// bytes may be left out where no byte of a key's body is after it.
    pub(crate) fn next_prefix(&self, input: &[u8], prefix: PrefixId, from: usize) -> Option<usize> {
        let literal = table().literals.get(prefix.0)?;
        self.prefixes.get(prefix.0)?.next(from, |from| find_from(input, from, literal.bytes))
    }

    /// Where the first literal of `class`, any but [`Class::PREFIX`], starts at or after `from` in
    /// `input`, the text these are of.
    pub(crate) fn next(&self, input: &[u8], from: usize, class: Class) -> Option<usize> {
        let starts = match class {
            Class::URL => &self.url,
            Class::SECRET => &self.secret,
            Class::HEADER => &self.header,
            _ => return None,
        };
        starts.next(from, |from| {
            let mut first = None;
            table().walk(input, from, class, |_, at| {
                first = Some(at);
                ControlFlow::Break(())
            });
            first
        })
    }
}

/// The start of the first `prefix` at or after `from`.
pub(crate) fn find_from(input: &[u8], from: usize, prefix: &[u8]) -> Option<usize> {
    let &first = prefix.first()?;
    let mut at = from;
    while let Some(offset) = input.get(at..).and_then(|rest| rest.iter().position(|&b| b == first)) {
        let start = at.saturating_add(offset);
        crate::work::add(offset);
        if input.get(start..).is_some_and(|rest| rest.starts_with(prefix)) {
            return Some(start);
        }
        at = start.saturating_add(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first `literal` at or after `from`, byte by byte.
    fn plain(input: &[u8], from: usize, literal: &[u8], any_case: bool) -> Option<usize> {
        let is = |w: &[u8]| if any_case { w.eq_ignore_ascii_case(literal) } else { w == literal };
        input.get(from..)?.windows(literal.len()).position(is).map(|at| from.saturating_add(at))
    }

    fn first_of(input: &[u8], from: usize, literals: &[&[u8]]) -> Option<usize> {
        literals.iter().filter_map(|l| plain(input, from, l, true)).min()
    }

    fn check(input: &[u8]) {
        let anchors = Anchors::of(input);
        assert!(anchors.serves(input));
        let text = String::from_utf8_lossy(input);
        for (prefix, body) in crate::formats::prefixes() {
            // A prefix of two bytes counts only with a byte of its body after it.
            let want = if prefix.len() < GRAM {
                (0..input.len()).find(|&at| {
                    input.get(at..).is_some_and(|r| r.starts_with(prefix) && r.get(prefix.len()).is_some_and(|b| body.contains(b)))
                })
            } else {
                plain(input, 0, prefix, false)
            };
            let got = anchors.next_prefix(input, PrefixId::of(prefix), 0);
            if prefix.len() < GRAM {
                // The table may hold one more: a byte with the same low bits as one of the body.
                assert!(got <= want || want.is_none(), "{prefix:?} in {text:?}");
                assert!(want.is_none() || got.is_some(), "{prefix:?} in {text:?}");
            } else {
                assert_eq!(got, want, "{prefix:?} in {text:?}");
            }
        }
        for from in 0..=input.len().saturating_add(1) {
            assert_eq!(anchors.next(input, from, Class::URL), first_of(input, from, &[b"://"]), "{from} {text:?}");
            assert_eq!(anchors.next(input, from, Class::SECRET), first_of(input, from, SECRET_HINTS), "{from} {text:?}");
            assert_eq!(anchors.next(input, from, Class::HEADER), first_of(input, from, HEADER_HINTS), "{from} {text:?}");
        }
    }

    #[test]
    fn every_literal_is_found_wherever_it_is() {
        let mut literals: Vec<Vec<u8>> = crate::formats::prefixes().iter().map(|(p, body)| [*p, &body[..1]].concat()).collect();
        literals.push(b"://".to_vec());
        for hint in SECRET_HINTS.iter().chain(HEADER_HINTS) {
            literals.push(hint.to_vec());
            literals.push(hint.to_ascii_uppercase());
        }
        for literal in &literals {
            for (before, after) in [("", ""), ("a", ""), ("", "z"), ("--", "-"), ("\u{e9} ", "\n"), ("ke", "ke")] {
                check(&[before.as_bytes(), literal, after.as_bytes()].concat());
                check(&[before.as_bytes(), literal, literal, after.as_bytes()].concat());
            }
            // Cut short, it is not there.
            check(&literal[..literal.len() - 1]);
        }
    }

    #[test]
    fn what_is_past_the_remembered_places_is_searched_for() {
        for (piece, class) in [("a://b ", Class::URL), ("my ToKen ", Class::SECRET), ("x-Token ", Class::HEADER)] {
            let input = piece.repeat(MAX_STARTS * 2);
            let anchors = Anchors::of(input.as_bytes());
            let first = anchors.next(input.as_bytes(), 0, class).expect("there");
            let (mut at, mut count) = (0, 0);
            while let Some(start) = anchors.next(input.as_bytes(), at, class) {
                assert_eq!(start, first + count * piece.len());
                (at, count) = (start + 1, count + 1);
            }
            assert_eq!(count, MAX_STARTS * 2, "{piece}");
        }
        let input = "a ghp_ ".repeat(MAX_STARTS * 2);
        let (anchors, id) = (Anchors::of(input.as_bytes()), PrefixId::of(b"ghp_"));
        let (mut at, mut count) = (0, 0);
        while let Some(start) = anchors.next_prefix(input.as_bytes(), id, at) {
            assert_eq!(start, 2 + count * 7);
            (at, count) = (start + 1, count + 1);
        }
        assert_eq!(count, MAX_STARTS * 2);
    }

    #[test]
    fn random_mixes_of_pieces_of_literals_are_searched_as_a_plain_search_does() {
        let pieces: &[&[u8]] = &[
            b"-----",
            b"BEGIN ",
            b"https://",
            b"discord.com/api/webhooks/",
            b"hooks.slack.com/services/",
            b"sk-",
            b"ant-",
            b"api03-",
            b"proj-",
            b"SK",
            b"a",
            b"0",
            b"K",
            b"\xeb",
            b"gh",
            b"p_",
            b"s_",
            b"key",
            b"-KEY",
            b"-tok",
            b"en",
            b"pa",
            b"ss",
            b"PWD",
            b"cook",
            b"ie",
            b"author",
            b"ization",
            b":",
            b"//",
            b" ",
            b"\n",
            b"\x0b",
            b"eyJ",
            b"glpat-",
            b"\xff",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..3000 {
            let mut text = Vec::new();
            for _ in 0..8 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.extend_from_slice(pieces[usize::try_from(state % pieces.len() as u64).expect("small")]);
            }
            check(&text);
        }
    }
}

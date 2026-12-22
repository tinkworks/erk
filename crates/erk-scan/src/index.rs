//! What one walk of a text tells every detector (#122).
//!
//! The detectors of one pass read the same text, and most start from a literal: the prefix of a
//! provider key, a word in a key's or a header's name, the `://` of a URL. The [`Index`] looks for
//! all of them at once. It holds the provider keys themselves, by detector, and for the rest which
//! blocks of the text hold a literal, so a detector passes over the blocks that hold none of its own
//! and reads the others as it always did.

use std::ops::Range;
use std::sync::OnceLock;

use crate::context::MARKS;
use crate::detect::Hits;
use crate::formats::{KeyStarts, key_starts};
use crate::literals::{Literal, Literals};

/// A block of text is this many bytes; a literal belongs to the block it starts in.
const BLOCK: usize = 64;

/// The literals one family of detectors starts from; a block holds one bit for each family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Mark {
    /// What the name of every header with credentials holds.
    Header = 1,
    /// What every key with a secret-like name holds.
    Secret = 2,
    /// The `://` of a URL.
    Url = 4,
}

const FAMILIES: [Mark; 3] = [Mark::Header, Mark::Secret, Mark::Url];

impl Mark {
    /// The literals of this family.
    pub(crate) fn literals(self) -> &'static Literals {
        static SETS: [OnceLock<Literals>; FAMILIES.len()] = [const { OnceLock::new() }; FAMILIES.len()];
        let [header, secret, url] = &SETS;
        let set = match self {
            Self::Header => header,
            Self::Secret => secret,
            Self::Url => url,
        };
        set.get_or_init(|| {
            let own = MARKS.iter().filter(|(_, families)| families.contains(&self));
            Literals::new(own.map(|&(text, _)| Literal { text, any_case: true }).collect())
        })
    }
}

/// Every literal, looked for together: the starts of the provider keys, then [`MARKS`].
struct Wanted {
    literals: Literals,
    keys: KeyStarts,
    /// The families of each literal after the keys', as bits.
    marks: Vec<u8>,
}

fn wanted() -> &'static Wanted {
    static WANTED: OnceLock<Wanted> = OnceLock::new();
    WANTED.get_or_init(|| {
        let keys = key_starts();
        let mut literals: Vec<Literal> = keys.texts().map(|text| Literal { text, any_case: false }).collect();
        literals.extend(MARKS.iter().map(|&(text, _)| Literal { text, any_case: true }));
        let marks = MARKS.iter().map(|(_, families)| families.iter().fold(0, |bits, &family| bits | family as u8)).collect();
        Wanted { literals: Literals::new(literals), keys, marks }
    })
}

/// What one walk of a text found.
#[derive(Debug)]
pub(crate) struct Index {
    /// The text the walk read, by address and length. A pass holds its text borrowed and unchanged, so
    /// the same address and length are the same bytes.
    text: (usize, usize),
    /// Every provider key, by its detector's place in `formats::detectors`, each in input order.
    keys: Vec<Vec<Range<usize>>>,
    /// Per [`BLOCK`] of the text, the families with a literal that starts in it, as bits.
    marks: Vec<u8>,
}

impl Index {
    pub(crate) fn of(input: &[u8]) -> Self {
        let Wanted { literals, keys: starts, marks: families } = wanted();
        let mut keys = vec![Vec::new(); starts.detectors()];
        // Where each detector looks for its next key: a start before that is part of what it read.
        let mut from = vec![0usize; starts.detectors()];
        let mut marks = vec![0u8; input.len().div_ceil(BLOCK)];
        literals.each(input, |start, literal| {
            if let Some(&families) = literal.checked_sub(starts.len()).and_then(|mark| families.get(mark)) {
                if let Some(block) = marks.get_mut(start / BLOCK) {
                    *block |= families;
                }
                return;
            }
            let Some(detector) = starts.detector(literal) else { return };
            let (Some(from), Some(keys)) = (from.get_mut(detector), keys.get_mut(detector)) else { return };
            if start < *from {
                return;
            }
            let (end, next) = starts.key_at(input, start, literal);
            *from = next;
            if let Some(end) = end {
                keys.push(start..end);
            }
        });
        Self { text: (input.as_ptr() as usize, input.len()), keys, marks }
    }

    /// Calls `read` with the index of `input`: the one the detectors of this pass share, or one of its
    /// own when they read another text.
    pub(crate) fn with<T>(input: &[u8], hits: &mut Hits, read: impl FnOnce(&Self, &mut Hits) -> T) -> T {
        let pass = hits.pass();
        let shared = pass.index.get_or_init(|| Self::of(input));
        if shared.text == (input.as_ptr() as usize, input.len()) { read(shared, hits) } else { read(&Self::of(input), hits) }
    }

    /// The provider keys of the detector at `detector` of `formats::detectors`.
    pub(crate) fn keys(&self, detector: usize) -> &[Range<usize>] {
        self.keys.get(detector).map_or(&[], Vec::as_slice)
    }

    /// The first position at or after `from` of `input`, the text of this index, where a literal of
    /// `mark` starts.
    pub(crate) fn next(&self, input: &[u8], from: usize, mark: Mark) -> Option<usize> {
        let mut at = from;
        loop {
            let block = at / BLOCK;
            let ahead = self.marks.get(block..)?.iter().position(|&families| families & mark as u8 != 0)?;
            let block = block.saturating_add(ahead);
            let start = at.max(block.saturating_mul(BLOCK));
            let end = block.saturating_add(1).saturating_mul(BLOCK);
            if let Some(found) = mark.literals().next_before(input, start, end) {
                return Some(found);
            }
            // The block's literals are all before `from`.
            at = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tear_pbt::prelude::*;
    use tear_pbt::property;

    #[test]
    fn each_family_is_found_wherever_it_starts_in_a_block() {
        for (text, families) in MARKS {
            for at in [0, 1, BLOCK - 2, BLOCK - 1, BLOCK, 5 * BLOCK - 1] {
                let mut input = vec![b'.'; at];
                input.extend_from_slice(text);
                let index = Index::of(&input);
                for family in FAMILIES {
                    let want = families.contains(&family).then_some(at);
                    assert_eq!(index.next(&input, 0, family), want, "{} at {at}, {family:?}", String::from_utf8_lossy(text));
                    assert_eq!(index.next(&input, at, family), want);
                    assert_eq!(index.next(&input, at + 1, family), None);
                }
            }
        }
    }

    #[test]
    fn the_next_mark_is_the_next_literal_of_its_family() {
        let texts = [
            "key",
            "Token",
            "PASS",
            "pwd",
            "secret",
            "cookie",
            "Authorization",
            "://",
            "k",
            "ey",
            ":/",
            " ",
            "é",
            "-",
            "a run of words with no mark in it, longer than one block of the index is",
        ];
        property(gens::vec(gens::usize_range(0..=texts.len() - 1), 0..=30), |_cx, picks: Vec<usize>| {
            let input: String = picks.iter().map(|&i| texts[i]).collect();
            let input = input.as_bytes();
            let index = Index::of(input);
            for family in FAMILIES {
                for from in 0..=input.len() + 1 {
                    prop_assert_eq!(index.next(input, from, family), family.literals().next(input, from), "{family:?} from {from}");
                }
            }
        })
        .check();
    }

    #[test]
    fn an_index_is_used_only_for_the_text_it_read() {
        let (first, second) = (b"a token".as_slice(), b"token a".as_slice());
        let mut hits = Hits::new(1);
        for (input, at) in [(first, 2), (second, 0), (first, 2)] {
            assert_eq!(Index::with(input, &mut hits, |index, _| index.next(input, 0, Mark::Secret)), Some(at));
        }
    }
}

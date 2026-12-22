//! Finding many short literals in one pass over a text.
//!
//! Most of a text holds no secret, and nearly every detector starts from a literal: a key prefix
//! (`ghp_`), a word in a key's name (`token`). Looking for each literal on its own reads the text
//! once per literal; [`Literals`] reads it once for all of them (`index.rs`). It only says where a literal
//! is: what is a secret there is decided by the same code as for one literal.

/// The most literals one set holds: one bit each.
const MAX_LITERALS: usize = 64;

/// Which literals may have a byte at each of their first three places, one bit per literal.
#[derive(Clone, Copy, Debug, Default)]
struct Places {
    first: u64,
    second: u64,
    third: u64,
}

/// One literal to look for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Literal {
    pub(crate) text: &'static [u8],
    /// ASCII letters match in either case.
    pub(crate) any_case: bool,
}

impl Literal {
    fn is(&self, at: usize, byte: u8) -> bool {
        self.text.get(at).is_some_and(|&l| l == byte || (self.any_case && l.eq_ignore_ascii_case(&byte)))
    }

    fn starts(&self, text: &[u8]) -> bool {
        text.get(..self.text.len()).is_some_and(|text| text.iter().enumerate().all(|(at, &byte)| self.is(at, byte)))
    }
}

/// Up to [`MAX_LITERALS`] literals of two bytes or more, looked for together.
#[derive(Debug)]
pub(crate) struct Literals {
    set: Vec<Literal>,
    /// The longest literal.
    longest: usize,
    places: Box<[Places; 256]>,
}

impl Literals {
    /// The set of `literals`.
    ///
    /// # Panics
    ///
    /// When there are more than 64 literals or one is shorter than two bytes: a literal that could
    /// not be looked for must not be skipped in silence. The sets are constants, so any scan of a
    /// test checks this.
    pub(crate) fn new(literals: Vec<Literal>) -> Self {
        assert!(literals.len() <= MAX_LITERALS, "too many literals for one set");
        assert!(literals.iter().all(|l| l.text.len() >= 2), "a literal is too short to look for");
        let mut places = Box::new([Places::default(); 256]);
        let mut bit = 1u64;
        for literal in &literals {
            for byte in 0..=u8::MAX {
                let place = &mut places[usize::from(byte)];
                place.first |= if literal.is(0, byte) { bit } else { 0 };
                place.second |= if literal.is(1, byte) { bit } else { 0 };
                // A literal of two bytes takes any third.
                place.third |= if literal.text.len() == 2 || literal.is(2, byte) { bit } else { 0 };
            }
            bit = bit.wrapping_shl(1);
        }
        let longest = literals.iter().map(|l| l.text.len()).max().unwrap_or(0);
        Self { set: literals, longest, places }
    }

    /// The first position at or after `from` where a literal starts.
    pub(crate) fn next(&self, input: &[u8], from: usize) -> Option<usize> {
        self.search(input, from, |start, _| Some(start))
    }

    /// The first position at or after `from` and before `until` where a literal starts.
    pub(crate) fn next_before(&self, input: &[u8], from: usize, until: usize) -> Option<usize> {
        // A literal that starts just before `until` ends within this.
        let end = until.saturating_add(self.longest).min(input.len());
        self.next(input.get(..end)?, from).filter(|&start| start < until)
    }

    /// Calls `found` with the start and the index of every literal in `input`, by start and then by
    /// index. Occurrences may overlap.
    pub(crate) fn each(&self, input: &[u8], mut found: impl FnMut(usize, usize)) {
        self.search(input, 0, |start, literal| {
            found(start, literal);
            None::<()>
        });
    }

    /// Calls `found` with each occurrence at or after `from` until it returns something.
    fn search<T>(&self, input: &[u8], from: usize, mut found: impl FnMut(usize, usize) -> Option<T>) -> Option<T> {
        let rest = input.get(from..)?;
        for (offset, window) in rest.windows(3).enumerate() {
            let &[a, b, c] = window else { continue };
            let may = self.places[usize::from(a)].first & self.places[usize::from(b)].second & self.places[usize::from(c)].third;
            if may != 0
                && let Some(out) = self.confirm(input, from.saturating_add(offset), may, &mut found)
            {
                return Some(out);
            }
        }
        // The last two bytes start no window of three, but may be a literal of two.
        let last = rest.len().checked_sub(2)?;
        let &[a, b] = rest.get(last..)? else { return None };
        let may = self.places[usize::from(a)].first & self.places[usize::from(b)].second;
        if may == 0 { None } else { self.confirm(input, from.saturating_add(last), may, &mut found) }
    }

    /// Calls `found` for each literal of `may` that is at `start`.
    fn confirm<T>(&self, input: &[u8], start: usize, may: u64, found: &mut impl FnMut(usize, usize) -> Option<T>) -> Option<T> {
        let rest = input.get(start..)?;
        let mut left = may;
        while left != 0 {
            let index = usize::try_from(left.trailing_zeros()).unwrap_or(MAX_LITERALS);
            left &= left.wrapping_sub(1);
            if self.set.get(index).is_some_and(|literal| literal.starts(rest))
                && let Some(out) = found(start, index)
            {
                return Some(out);
            }
        }
        None
    }
}

/// How many bytes [`find_byte`] asks about at a time.
const BLOCK: usize = 256;

/// The first position at or after `from` that holds `byte`. For a byte that is rare in text: whole
/// blocks without it are passed with the standard library's word-at-a-time `contains`.
pub(crate) fn find_byte(input: &[u8], from: usize, byte: u8) -> Option<usize> {
    let mut at = from;
    for block in input.get(from..)?.chunks(BLOCK) {
        if block.contains(&byte) {
            return block.iter().position(|&b| b == byte).map(|offset| at.saturating_add(offset));
        }
        at = at.saturating_add(block.len());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tear_pbt::prelude::*;
    use tear_pbt::property;

    const SET: &[&[u8]] = &[b"SK", b"ab", b"abc", b"a_b-c", b"bc", b"keys"];

    /// Every occurrence, by comparing each literal at each position.
    fn naive(input: &[u8], any_case: bool) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for start in 0..input.len() {
            for (index, literal) in SET.iter().enumerate() {
                let text = input.get(start..).and_then(|rest| rest.get(..literal.len())).unwrap_or_default();
                if text == *literal || (any_case && text.eq_ignore_ascii_case(literal)) {
                    out.push((start, index));
                }
            }
        }
        out
    }

    fn all(set: &Literals, input: &[u8]) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        set.each(input, |start, index| out.push((start, index)));
        out
    }

    #[test]
    fn every_occurrence_is_found_whatever_the_text() {
        // Mostly bytes of the literals, so near misses, overlaps and literals at the end are common.
        let bytes = gens::vec(gens::usize_range(0..=15), 0..=60);
        property(bytes, |cx, picks: Vec<usize>| {
            let input: Vec<u8> = picks.iter().map(|&i| b"SKabc_-keysBkA\xc3 ".get(i).copied().unwrap_or(b'\n')).collect();
            for any_case in [false, true] {
                let set = Literals::new(SET.iter().map(|text| Literal { text, any_case }).collect());
                let want = naive(&input, any_case);
                prop_assert_eq!(&all(&set, &input), &want);
                for from in 0..=input.len() + 1 {
                    let next = want.iter().map(|&(start, _)| start).find(|&start| start >= from);
                    prop_assert_eq!(set.next(&input, from), next, "from {from}");
                    for until in [from, from + 1, from + 2, from + 9] {
                        prop_assert_eq!(set.next_before(&input, from, until), next.filter(|&start| start < until));
                    }
                }
                if want.iter().any(|&(start, _)| start + 2 == input.len()) {
                    cx.collect("in the last two bytes");
                }
            }
            for from in 0..=input.len() + 1 {
                let next = input.iter().enumerate().position(|(i, &b)| i >= from && b == b'-');
                prop_assert_eq!(find_byte(&input, from, b'-'), next, "from {from}");
            }
        })
        .cover("in the last two bytes", 1.0)
        .check();
    }

    #[test]
    fn a_byte_is_found_on_either_side_of_a_block_edge() {
        for at in [0, BLOCK - 1, BLOCK, BLOCK + 1, 3 * BLOCK] {
            let mut input = vec![b'a'; 3 * BLOCK + 1];
            input[at] = b':';
            assert_eq!(find_byte(&input, 0, b':'), Some(at));
            assert_eq!(find_byte(&input, at, b':'), Some(at));
            assert_eq!(find_byte(&input, at + 1, b':'), None);
        }
    }

    #[test]
    #[should_panic(expected = "too many literals")]
    fn a_set_too_large_is_refused_rather_than_cut() {
        let _ = Literals::new(vec![Literal { text: b"ab", any_case: false }; MAX_LITERALS + 1]);
    }

    #[test]
    #[should_panic(expected = "too short")]
    fn a_literal_too_short_is_refused() {
        let _ = Literals::new(vec![Literal { text: b"a", any_case: false }]);
    }
}

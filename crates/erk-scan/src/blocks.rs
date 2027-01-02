//! The PEM blocks of a text, for a caller that scans it in parts.
//!
//! A line alone does not show that it is in a block: the lines of a private key can look too regular for
//! the entropy detector, and those of a certificate look like secrets. So a caller that scans a diff or
//! a log line by line, or a patch that JSON holds as a list of lines, finds the [`Blocks`] of the whole
//! text first ([`Scanner::blocks_of`]) and scans each part with its own ([`Scanner::scan_part`]).

use std::ops::Range;

use crate::anchors::find_from;
use crate::context::Field;
use crate::formats::{BEGIN, PrivateKeyBlock, blob, key_lines};
use crate::scan::Scanner;

/// Where the PEM blocks of a text are, and its wrapped images and certificates. The default has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blocks {
    /// The lines of private keys: at most one range a line, without its line break or indent. Sorted
    /// and disjoint, as are `public`.
    pub(crate) keys: Vec<Range<usize>>,
    /// The BEGIN and END lines and the base64 of public blocks, which the entropy detector skips. What
    /// stands before them on a line is no part of them.
    pub(crate) public: Vec<Range<usize>>,
}

/// A public block, and the parts of it that are skipped.
type Public = (Range<usize>, Vec<Range<usize>>);

/// The texts a caller scans one by one, as ranges of the whole text: sorted and disjoint.
struct Parts<'a> {
    text: &'a [u8],
    field: Field,
    spans: Vec<Range<usize>>,
    /// Whether the caller finds more in a part, by its index, than a scan of it does.
    finds_more: &'a dyn Fn(usize) -> bool,
}

impl Parts<'_> {
    /// Which of the parts `range` has a byte in.
    fn with(&self, range: &Range<usize>) -> Range<usize> {
        self.spans.partition_point(|span| span.end <= range.start)..self.spans.partition_point(|span| span.start < range.end)
    }

    /// The blocks of the text. A public one with a hit in a part that it is in is left out, so its lines are
    /// read: once the hit is redacted it is no whole block, and redacting twice must change nothing.
    ///
    /// That can make a hit of what stands in a part with the next block or the one before, so that one is
    /// judged again there, and so on. A part has at most two blocks that go on outside it, the one that ends
    /// in it and the one that starts in it, so it is scanned at most twice here.
    fn blocks(&self, scanner: &Scanner, keys: Vec<Range<usize>>, public: Vec<Public>) -> Blocks {
        // One that is in a single part is found there.
        let (parts, lines): (Vec<Range<usize>>, Vec<Vec<Range<usize>>>) =
            public.into_iter().map(|(block, lines)| (self.with(&block), lines)).filter(|(parts, _)| parts.len() > 1).unzip();
        let all = Blocks { keys, public: lines.iter().flatten().cloned().collect() };
        let mut clean = Vec::with_capacity(parts.len());
        let mut last: Option<(usize, bool)> = None;
        for parts in &parts {
            let mut hit = false;
            for index in parts.clone() {
                let known = last.filter(|&(part, _)| part == index).map(|(_, hit)| hit);
                let here = known.unwrap_or_else(|| self.has_hit(scanner, index, &all.keys, &all.public));
                last = Some((index, here));
                hit |= here;
            }
            clean.push(!hit);
        }
        let mut dropped: Vec<usize> = clean.iter().enumerate().filter(|&(_, clean)| !clean).map(|(block, _)| block).collect();
        while let Some(block) = dropped.pop() {
            for next in [block.checked_sub(1), block.checked_add(1)].into_iter().flatten() {
                let (Some(of_block), Some(of_next), Some(lines)) = (parts.get(block), parts.get(next), lines.get(next)) else { continue };
                let shared = of_block.start.max(of_next.start)..of_block.end.min(of_next.end);
                if let Some(clean) = clean.get_mut(next).filter(|clean| **clean)
                    && shared.into_iter().any(|index| self.has_hit(scanner, index, &all.keys, lines))
                {
                    *clean = false;
                    dropped.push(next);
                }
            }
        }
        let public = lines.into_iter().zip(clean).filter(|(_, clean)| *clean).flat_map(|(lines, _)| lines).collect();
        Blocks { public, ..all }
    }

    /// Whether the part at `index` has a hit when it is scanned with these `keys` and `public` blocks.
    fn has_hit(&self, scanner: &Scanner, index: usize, keys: &[Range<usize>], public: &[Range<usize>]) -> bool {
        let Some((span, part)) = self.spans.get(index).and_then(|span| Some((span, self.text.get(span.clone())?))) else { return true };
        let blocks = Blocks { keys: cut(keys, span), public: cut(public, span) };
        // A scan that fails here fails again when the caller scans the part.
        scanner.scan_part(self.field, part, &blocks).map_or(true, |scan| !scan.report.findings().is_empty()) || (self.finds_more)(index)
    }
}

/// The lines of the private keys of `text`, and each public block with its lines.
fn find(text: &[u8]) -> (Vec<Range<usize>>, Vec<Public>) {
    let (mut keys, mut public) = (Vec::new(), Vec::new());
    let mut at = 0;
    let mut header = find_from(text, 0, BEGIN);
    while let Some(start) = next_start(text, at, header) {
        at = start.saturating_add(1);
        if header != Some(start) {
            if let Some(end) = blob::end(text, start, crate::entropy::MAX_PEM_BLOCK) {
                public.push((start..end, std::iter::once(start..end).collect()));
                at = end;
            }
            continue;
        }
        if let Some(end) = PrivateKeyBlock::block_end(text, start) {
            keys.extend(key_lines::parts(text, start..end));
            at = end;
        } else if let Some((end, parts)) = crate::entropy::public_block_end(text, start) {
            // Read line by line, a line that is not like the others is a hit.
            if let Some(parts) = parts.or_else(|| key_lines::public_parts(text, &(start..end))) {
                public.push((start..end, parts));
            }
            at = end;
        }
        header = find_from(text, at, BEGIN);
    }
    (keys, public)
}

/// Where a block may start next: at the PEM `header`, or at base64 before it.
fn next_start(text: &[u8], at: usize, header: Option<usize>) -> Option<usize> {
    let before = text.get(..header.unwrap_or(text.len())).unwrap_or_default();
    blob::find(before, at).or(header)
}

impl Scanner {
    /// The blocks of `text`, whose lines the caller scans one by one, without the first `marker` bytes of
    /// each: one in a diff.
    pub fn blocks_of(&self, text: &[u8], marker: usize) -> Blocks {
        let (keys, mut public) = find(text);
        // One on a single line is found there.
        public.retain(|(block, _)| text.get(block.clone()).is_some_and(|block| block.contains(&b'\n')));
        if public.is_empty() {
            return Blocks { keys, public: Vec::new() };
        }
        let mut at = 0usize;
        let spans = text.split(|&b| b == b'\n').map(|line| {
            let end = at.saturating_add(line.len());
            let span = at.saturating_add(marker).min(end)..end;
            at = end.saturating_add(1);
            span
        });
        Parts { text, field: Field::NONE, spans: spans.collect(), finds_more: &|_| false }.blocks(self, keys, public)
    }

    /// The blocks of a text that comes as a list of its lines, for each line its own. The caller scans
    /// each as the value of `field`. `None` is an item that is no text, which ends a block. Empty when none
    /// starts in a line, so most lists cost one search.
    pub fn blocks_of_list(&self, lines: &[Option<&str>], field: Field) -> Vec<Blocks> {
        self.blocks_of_list_with(lines, field, &|_| false)
    }

    /// [`Self::blocks_of_list`] for a caller that reads more of a line than [`Self::scan_part`] does, such as
    /// text escaped in it: `finds_more` says whether that has a hit. A public block with such a line is left
    /// out, as one with any other hit is. It is asked only about the lines of public blocks.
    pub fn blocks_of_list_with(&self, lines: &[Option<&str>], field: Field, finds_more: &dyn Fn(&str) -> bool) -> Vec<Blocks> {
        let starts = |line: &&str| next_start(line.as_bytes(), 0, find_from(line.as_bytes(), 0, BEGIN)).is_some();
        if !lines.iter().flatten().any(starts) {
            return Vec::new();
        }
        let mut text = Vec::new();
        let mut spans = Vec::with_capacity(lines.len());
        for line in lines {
            let start = text.len();
            text.extend_from_slice(line.map_or(b"\0".as_slice(), str::as_bytes));
            spans.push(start..text.len());
            text.push(b'\n');
        }
        let (keys, public) = find(&text);
        let finds_more = |index: usize| lines.get(index).copied().flatten().is_some_and(finds_more);
        let blocks = Parts { text: &text, field, spans: spans.clone(), finds_more: &finds_more }.blocks(self, keys, public);
        spans.into_iter().map(|span| blocks.within(span)).collect()
    }
}

impl Blocks {
    /// What of these is in `part` of the text, as ranges of that part.
    #[must_use]
    pub fn within(&self, part: Range<usize>) -> Self {
        Self { keys: cut(&self.keys, &part), public: cut(&self.public, &part) }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.public.is_empty()
    }
}

/// What of `ranges`, sorted and disjoint, is in `part`, as ranges of that part.
fn cut(ranges: &[Range<usize>], part: &Range<usize>) -> Vec<Range<usize>> {
    let first = ranges.partition_point(|range| range.end <= part.start);
    let rest = ranges.get(first..).unwrap_or_default();
    rest.iter()
        .take_while(|range| range.start < part.end)
        .map(|range| range.start.max(part.start).saturating_sub(part.start)..range.end.min(part.end).saturating_sub(part.start))
        .collect()
}

#[cfg(test)]
#[expect(clippy::arithmetic_side_effects, reason = "small numbers, and a panic fails the test")]
mod tests;

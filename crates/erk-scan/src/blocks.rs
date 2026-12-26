//! The PEM blocks of a text, for a caller that scans it in parts.
//!
//! A line alone does not show that it is in a block: the lines of a private key can look too regular for
//! the entropy detector, and those of a certificate look like secrets. So a caller that scans a diff or
//! a log line by line, or a patch that JSON holds as a list of lines, finds the [`Blocks`] of the whole
//! text first and scans each part with its own ([`Scanner::scan_part`](crate::Scanner::scan_part)).

use std::ops::Range;

use crate::anchors::find_from;
use crate::formats::{BEGIN, PrivateKeyBlock, key_lines};

/// Where the PEM blocks of a text are. The default has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blocks {
    /// The lines of private keys: at most one range a line, without its line break or indent. Sorted
    /// and disjoint, as are `public`.
    pub(crate) keys: Vec<Range<usize>>,
    /// Blocks of public material, through their END lines: the entropy detector skips them.
    pub(crate) public: Vec<Range<usize>>,
}

impl Blocks {
    /// The blocks of `text`.
    pub fn of(text: &[u8]) -> Self {
        let mut blocks = Self::default();
        let mut at = 0;
        while let Some(start) = find_from(text, at, BEGIN) {
            at = start.saturating_add(1);
            if let Some(end) = PrivateKeyBlock::block_end(text, start) {
                blocks.keys.extend(key_lines::parts(text, start..end));
                at = end;
            } else if let Some(end) = crate::entropy::public_block_end(text, start) {
                blocks.public.push(start..end);
                at = end;
            }
        }
        blocks
    }

    /// The blocks of a text that comes as a list of its lines, for each line its own. `None` is an item
    /// that is no text, which ends a block. Empty when no line holds a header, so most lists cost one
    /// search.
    pub fn of_list(lines: &[Option<&str>]) -> Vec<Self> {
        if !lines.iter().flatten().any(|line| find_from(line.as_bytes(), 0, BEGIN).is_some()) {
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
        let blocks = Self::of(&text);
        spans.into_iter().map(|span| blocks.within(span)).collect()
    }

    /// What of these is in `part` of the text, as ranges of that part.
    #[must_use]
    pub fn within(&self, part: Range<usize>) -> Self {
        let cut = |ranges: &[Range<usize>]| {
            let first = ranges.partition_point(|range| range.end <= part.start);
            let rest = ranges.get(first..).unwrap_or_default();
            rest.iter()
                .take_while(|range| range.start < part.end)
                .map(|range| range.start.max(part.start).saturating_sub(part.start)..range.end.min(part.end).saturating_sub(part.start))
                .collect()
        };
        Self { keys: cut(&self.keys), public: cut(&self.public) }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.public.is_empty()
    }
}

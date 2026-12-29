//! Detectors: each finds the byte ranges of one family of secrets.

use std::ops::Range;
use std::sync::{Arc, OnceLock};

use crate::anchors::{Anchors, PrefixId};
use crate::classifier::{Classifier, DecisionPolicy};
use crate::known::Harmless;
use crate::report::Kind;

/// Where one detector reports what it found: an append-only list of byte ranges of the input.
///
/// Each detector gets its own `Hits`, and the scanner stamps every range with the detector's
/// [`Detector::kind`]. So a detector can neither remove another detector's hits nor choose a kind
/// at run time. The list holds at most [`Limits::max_hits`](crate::Limits::max_hits) ranges across
/// the whole scan; one more fails the scan with [`ScanError::TooManyHits`](crate::ScanError::TooManyHits).
/// A range inside a single range an earlier detector reported takes no slot: it would change
/// neither the output nor the report, so a key that a format detector and the entropy detector both
/// find counts once. A range that only several earlier ranges cover together, touching or
/// overlapping, takes a slot, as it can join them into one finding. Ranges inside one have a limit
/// of their own, the same number per detector, so a detector that pushes until a push is refused
/// still stops.
#[derive(Debug)]
pub struct Hits {
    ranges: Vec<Range<usize>>,
    /// One optional label per range in `ranges`, always the same length as `ranges`.
    labels: Vec<Option<String>>,
    capacity: usize,
    /// The most pushes inside `covered`.
    limit: usize,
    overflowed: bool,
    /// What earlier detectors reported, less any range inside another: non-empty ranges whose starts
    /// and ends both rise.
    covered: Vec<Range<usize>>,
    /// How many of `ranges` a first reading of this detector pushed, sorted and disjoint: what a second
    /// one finds inside one of them takes no slot either ([`read_again`](Self::read_again)).
    first_read: usize,
    /// How many ranges inside `covered`, `opaque` or those of a first reading were pushed.
    repeats: usize,
    /// The placeholders in the text of a kind the scan's detectors have, so ones it could have
    /// written, holding only a kind name and a digest; sorted and disjoint. An unlabeled hit inside
    /// one is dropped and takes no slot, like one inside `covered`: such a placeholder holds no
    /// secret, and a detector that reads a stretch of text that ends in one (a bounded token, a
    /// value) can land on a piece of it. A labeled (known-secret) hit is kept: its range is widened to the whole placeholder.
    opaque: std::sync::Arc<[Range<usize>]>,
    /// What the detectors of one pass over one text share, so a walk several of them need runs once.
    pass: Arc<Pass>,
}

/// Work shared by the detectors of one pass over one text: the scanner hands every detector's
/// [`Hits`] the same `Pass`. Each entry remembers the text it was made from and is used only for
/// that text.
#[derive(Debug, Default)]
pub(crate) struct Pass {
    /// Where the literals the detectors start from are.
    anchors: OnceLock<Anchors>,
    /// Every assignment of a secret-like key, sorted by syntax (`context::Walk`).
    pub(crate) assignments: OnceLock<crate::context::Walk>,
    /// The field the text is the whole value of, for a scan of one ([`crate::Scanner::scan_field`]).
    pub(crate) field: Option<crate::context::Field>,
    /// The parts of the text known to be public before it is read ([`crate::Blocks`]): the entropy
    /// detector skips them. Sorted and disjoint.
    pub(crate) public: Vec<Range<usize>>,
}

/// Where the one of `ranges` ends that `at` is in. They are sorted and disjoint.
pub(crate) fn end_of_range_at(ranges: &[Range<usize>], at: usize) -> Option<usize> {
    let after = ranges.partition_point(|range| range.start <= at);
    ranges.get(after.checked_sub(1)?).filter(|range| at < range.end).map(|range| range.end)
}

impl Pass {
    /// A pass over the value of `field`, if it is one, `public` parts of which are public.
    pub(crate) fn knowing(field: Option<crate::context::Field>, public: Vec<Range<usize>>) -> Self {
        Self { field, public, ..Self::default() }
    }

    /// Calls `read` with the anchors of `input`, those of the pass when it is the text of the pass.
    pub(crate) fn anchored<T>(&self, input: &[u8], read: impl FnOnce(&Anchors) -> T) -> T {
        match self.anchors.get_or_init(|| Anchors::of(input)) {
            shared if shared.serves(input) => read(shared),
            _ => read(&Anchors::of(input)),
        }
    }
}

impl Hits {
    #[cfg(test)]
    pub(crate) fn new(capacity: usize) -> Self {
        Self::after(capacity, capacity, Vec::new())
    }

    /// A sink with room for `capacity` new hits and `limit` hits inside one of the earlier detectors'
    /// `covered` ranges (non-empty, none inside another, sorted by start and so by end too).
    pub(crate) fn after(capacity: usize, limit: usize, covered: Vec<Range<usize>>) -> Self {
        Self::sharing(capacity, limit, covered, Arc::from([]), Arc::default())
    }

    /// [`Self::after`] for a detector of a pass: `opaque` (placeholders of the text of the scan's kinds,
    /// sorted, disjoint) is opaque to unlabeled hits, and `pass` is shared with the pass's other detectors.
    /// The scan makes one for each detector and text, so it allocates nothing.
    pub(crate) fn sharing(capacity: usize, limit: usize, covered: Vec<Range<usize>>, opaque: Arc<[Range<usize>]>, pass: Arc<Pass>) -> Self {
        Self {
            ranges: Vec::new(),
            labels: Vec::new(),
            capacity,
            limit,
            overflowed: false,
            covered,
            first_read: 0,
            repeats: 0,
            opaque,
            pass,
        }
    }

    /// The same sink, sharing `pass` with the other detectors of this pass over the same text.
    #[cfg(test)]
    pub(crate) fn in_pass(mut self, pass: Arc<Pass>) -> Self {
        self.pass = pass;
        self
    }

    /// The work shared by the detectors of this pass.
    pub(crate) fn pass(&self) -> Arc<Pass> {
        Arc::clone(&self.pass)
    }

    /// Where `prefix` first starts at or after `from` in `input` ([`Anchors::next_prefix`]).
    pub(crate) fn next_prefix(&self, input: &[u8], prefix: PrefixId, from: usize) -> Option<usize> {
        self.pass.anchored(input, |anchors| anchors.next_prefix(input, prefix, from))
    }

    /// The field the text is the whole value of, if the scan was told one.
    pub(crate) fn field(&self) -> Option<crate::context::Field> {
        self.pass.field
    }

    /// Where the public part of the text that `at` is in ends, if the scan was told of one.
    pub(crate) fn public_until(&self, at: usize) -> Option<usize> {
        end_of_range_at(&self.pass.public, at)
    }

    /// The most pushes this sink takes before [`overflowed`](Self::overflowed) is true: each push
    /// takes a slot, takes one of the repeats inside an earlier range, or overflows.
    pub(crate) fn most_pushes(&self) -> usize {
        self.capacity.saturating_add(self.limit).saturating_add(1)
    }

    /// Records that `range` of the input is a secret. Order does not matter and ranges may
    /// overlap. A range must be non-empty and inside the input, or the scan fails with
    /// [`ScanError::InvalidHit`](crate::ScanError::InvalidHit).
    pub fn push(&mut self, range: Range<usize>) {
        self.record(range, None);
    }

    /// Records that `range` of the input is a known secret with the user's `label`. The label
    /// stays out of the placeholder and goes into the finding when this hit is its representative;
    /// a hit inside an earlier detector's range takes no slot and its label is dropped, as that
    /// earlier finding wins.
    pub(crate) fn push_labeled(&mut self, range: Range<usize>, label: String) {
        self.record(range, Some(label));
    }

    fn record(&mut self, range: Range<usize>, label: Option<String>) {
        if self.is_covered(&range) || self.is_read(&range) || (label.is_none() && self.in_placeholder(&range)) {
            if self.repeats < self.limit {
                self.repeats = self.repeats.saturating_add(1);
            } else {
                self.overflowed = true;
            }
        } else if self.ranges.len() < self.capacity {
            self.ranges.push(range);
            self.labels.push(label);
        } else {
            self.overflowed = true;
        }
    }

    /// True if a non-empty `range` lies inside a single range an earlier detector reported: the last
    /// covered range that starts at or before it reaches furthest of those, as ends rise.
    fn is_covered(&self, range: &Range<usize>) -> bool {
        let after = self.covered.partition_point(|c| c.start <= range.start);
        range.start < range.end && after.checked_sub(1).and_then(|i| self.covered.get(i)).is_some_and(|c| range.end <= c.end)
    }

    /// Says that the detector reads the text a second time, after a reading that pushed sorted, disjoint
    /// ranges: a secret both find counts once.
    pub(crate) fn read_again(&mut self) {
        self.first_read = self.ranges.len();
    }

    /// True if a non-empty `range` lies inside one that the detector's first reading pushed.
    fn is_read(&self, range: &Range<usize>) -> bool {
        let read = self.ranges.get(..self.first_read).unwrap_or_default();
        let after = read.partition_point(|r| r.start <= range.start);
        range.start < range.end && after.checked_sub(1).and_then(|i| read.get(i)).is_some_and(|r| range.end <= r.end)
    }

    /// The length of the placeholder of one of the scan's kinds that starts at `at` of the text, if
    /// one does: one the scan could have written, so it holds no secret.
    pub(crate) fn placeholder_at(&self, at: usize) -> Option<usize> {
        let span = self.opaque.get(self.opaque.partition_point(|p| p.start < at))?;
        (span.start == at).then(|| span.end.saturating_sub(span.start))
    }

    /// True if a placeholder of the scan's kinds starts in `range` of the text.
    pub(crate) fn placeholder_in(&self, range: Range<usize>) -> bool {
        self.opaque.get(self.opaque.partition_point(|p| p.start < range.start)).is_some_and(|p| p.start < range.end)
    }

    /// True if `range` of `text` holds at least one placeholder of the scan's kinds and nothing else
    /// but ASCII blanks: a value that is no secret, so redacting twice changes nothing. A
    /// placeholder of any other kind (`[ERK:hunter2]`) is text like any other (#112).
    pub(crate) fn only_placeholders(&self, text: &[u8], range: Range<usize>) -> bool {
        let blank = |at: usize| text.get(at).is_some_and(u8::is_ascii_whitespace);
        let mut at = range.start;
        while at < range.end && blank(at) {
            at = at.saturating_add(1);
        }
        let mut any = false;
        while at < range.end {
            let Some(len) = self.placeholder_at(at) else { return false };
            any = true;
            at = at.saturating_add(len);
            while at < range.end && blank(at) {
                at = at.saturating_add(1);
            }
        }
        any && at == range.end
    }

    /// True if a non-empty `range` lies inside one placeholder.
    fn in_placeholder(&self, range: &Range<usize>) -> bool {
        let after = self.opaque.partition_point(|p| p.start <= range.start);
        range.start < range.end && after.checked_sub(1).and_then(|i| self.opaque.get(i)).is_some_and(|p| range.end <= p.end)
    }

    /// True once a [`push`](Self::push) was refused for the scan's hit limit: the scan then fails, so
    /// a detector may stop. It must not stop before: the limit being reached is not an overflow, and
    /// a detector that stopped there would leave its remaining secrets unredacted in an `Ok` scan.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// How many hits were pushed and not refused, those inside an earlier detector's included.
    pub(crate) fn len(&self) -> usize {
        self.ranges.len().saturating_add(self.repeats)
    }

    #[cfg(test)]
    pub(crate) fn into_ranges(self) -> Vec<Range<usize>> {
        self.ranges
    }

    /// The ranges this detector added with their optional labels, and the earlier detectors'
    /// ranges.
    pub(crate) fn into_parts(self) -> HitParts {
        HitParts { ranges: self.ranges, labels: self.labels, covered: self.covered }
    }
}

/// What a detector added to its [`Hits`] sink, plus the earlier detectors' covered ranges.
pub(crate) struct HitParts {
    pub(crate) ranges: Vec<Range<usize>>,
    /// One optional label per range in `ranges`, always the same length.
    pub(crate) labels: Vec<Option<String>>,
    pub(crate) covered: Vec<Range<usize>>,
}

/// Finds secrets of one kind in the input.
///
/// A detector for several kinds is several detectors. A detector must not panic on any input.
pub trait Detector: Send + Sync {
    /// The kind of every hit this detector reports; it must not change. A [`Kind`] is made only from a
    /// [`KindName`](crate::KindName) type, so no byte of the input can become part of it.
    fn kind(&self) -> Kind;

    /// Pushes onto `hits` the range of each secret found in `input`.
    fn detect(&self, input: &[u8], hits: &mut Hits);

    /// The length of the shortest text this detector can find something in: it is not run on a
    /// shorter one, so one byte too many here misses a secret. It must not change. The default, 0,
    /// runs it on every text.
    fn shortest_text(&self) -> usize {
        0
    }
}

/// The length of the shortest of `words`, 0 for none: what [`Detector::shortest_text`] is made of.
pub(crate) fn shortest<T: AsRef<[u8]>>(words: &[T]) -> usize {
    words.iter().map(|word| word.as_ref().len()).min().unwrap_or(0)
}

/// The detectors [`Scanner::default`](crate::Scanner) runs, one family per line: provider key
/// formats first. The scan merges overlapping hits into one finding that covers their union and is
/// named by the hit that starts first; of hits that start at the same byte, the longer, and of hits
/// with the same range, the earlier detector's. So a format names the finding only when its key
/// starts where the context's value does (`GITHUB_TOKEN=ghp_…`), not inside it
/// (`"token": "Bearer ghp_…"` is one `json-secret`).
pub fn builtin() -> Vec<Box<dyn Detector>> {
    let mut all = crate::formats::detectors();
    all.extend(crate::context::detectors());
    all.extend(crate::entropy::detectors());
    all
}

/// The [`builtin`] detectors with `classifier` attached to the entropy detector only, and `policy`
/// deciding when its decision suppresses a candidate.
///
/// Provider-format, context and known-secret detectors never receive a candidate and are never
/// gated by the classifier. `Scanner::with_classifier` builds a scanner from this list under the
/// default limits; call this directly to add more detectors (for example a known-secret matcher)
/// via `Scanner::new` while keeping the classifier on entropy candidates. Errors, invalid
/// decisions, low confidence and panics from the classifier keep the hit.
pub fn builtin_with_classifier(classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Vec<Box<dyn Detector>> {
    let mut all = crate::formats::detectors();
    all.extend(crate::context::detectors());
    all.extend(crate::entropy::detectors_with_classifier(classifier, policy));
    all
}

/// The [`builtin`] detectors, of which the entropy detector drops the strings in `harmless`; with a
/// `classifier`, it asks that about the others as in [`builtin_with_classifier`].
///
/// Only the entropy detector's tokens can be dropped. What a provider-format, context or
/// known-secret detector finds is reported even if it is marked as harmless.
pub fn builtin_with_harmless(harmless: Harmless, classifier: Option<(Box<dyn Classifier>, DecisionPolicy)>) -> Vec<Box<dyn Detector>> {
    let mut all = crate::formats::detectors();
    all.extend(crate::context::detectors());
    all.extend(crate::entropy::detectors_with_harmless(harmless, classifier));
    all
}

#[cfg(test)]
mod tests;

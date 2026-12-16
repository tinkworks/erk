//! Why a scan failed, and the limits that make it fail.

use std::fmt;
use std::ops::Range;

use crate::report::Kind;

/// Bounds on what one [`Scanner::scan`](crate::Scanner::scan) call accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest input, in bytes. A longer one fails with [`ScanError::InputTooLarge`].
    pub max_input_bytes: usize,
    /// The most hits all detectors together may report. One more fails with
    /// [`ScanError::TooManyHits`]. Every hit costs a finding and a placeholder in the output, so
    /// this bounds the output as well. A hit inside a single hit an earlier detector reported takes
    /// no slot (a key that its format and the entropy detector both find counts once); each detector
    /// may report up to this many of those too. A hit that only several earlier hits cover together
    /// takes a slot. The limit counts every pass of a scan together: in a pass over the redacted
    /// text, a hit inside one placeholder is inside the hit it replaced, so it takes no slot.
    pub max_hits: usize,
}

impl Limits {
    /// 64 MiB: far above any transcript or diff. The input and the output (at most the input plus
    /// one placeholder per hit) are the large buffers of a scan.
    pub const DEFAULT_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

    /// 100,000 hits: far more secrets than any one transcript holds. At about 100 bytes a finding
    /// (a placeholder and its range) the hits take around 10 MB; with [`Self::DEFAULT_MAX_INPUT_BYTES`]
    /// a scan stays under about 150 MB, so it fits in memory on a 32-bit target too.
    pub const DEFAULT_MAX_HITS: usize = 100_000;
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_input_bytes: Self::DEFAULT_MAX_INPUT_BYTES, max_hits: Self::DEFAULT_MAX_HITS }
    }
}

/// Why a scan returned no output. It never holds any byte of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanError {
    /// The input is longer than [`Limits::max_input_bytes`].
    InputTooLarge { len: usize, limit: usize },
    /// The detectors reported more than [`Limits::max_hits`] hits in all.
    TooManyHits { limit: usize },
    /// A detector returned an empty range or one outside the input: a bug in that detector. In a
    /// later pass the input is the redacted text that pass read, and `input_len` its length.
    InvalidHit { kind: Kind, range: Range<usize>, input_len: usize },
    /// The last of [`MAX_PASSES`](crate::MAX_PASSES) passes of the detectors still found a new
    /// secret in the redacted text, so the output was not settled: redacting it again could change
    /// it.
    Unsettled { passes: usize },
    /// A merged or fixed-point finding is wider than the scan's match-span cap (`MAX_MATCH_SPAN`),
    /// so reporting it would exceed the span the streaming carry's trail margin covers. The scan
    /// fails closed with no output instead of widening past the bound.
    MergedFindingTooLarge { span: usize, limit: usize },
    /// A streaming scan could not free carry space while its buffer was full: a detector reported
    /// a hit spanning more than the carry window's un-emitted tail allows, a merged finding
    /// exceeded the scan's match-span cap, or a detector read farther ahead than the window, so the
    /// stream cannot keep its bounded-memory and whole-input-equality guarantees at once. The
    /// built-in detectors and the known-secret matcher report bounded spans within
    /// [`STREAM_CARRY_BYTES`](crate::STREAM_CARRY_BYTES); a custom [`crate::Detector`] must too.
    /// Earlier `feed` output cannot be retracted (see [`Scanner::stream`](crate::Scanner::stream)).
    StreamCarryExceeded { limit: usize },
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { len, limit } => {
                write!(f, "input is {len} bytes, over the scan limit of {limit} bytes")
            }
            Self::TooManyHits { limit } => write!(f, "detectors reported more than {limit} hits, over the scan limit"),
            Self::InvalidHit { kind, range, input_len } => {
                write!(f, "detector {kind} returned the range {}..{} for an input of {input_len} bytes", range.start, range.end)
            }
            Self::Unsettled { passes } => write!(f, "redaction did not settle: pass {passes} of the detectors still found a new secret"),
            Self::MergedFindingTooLarge { span, limit } => {
                write!(f, "a merged finding spans {span} bytes, over the {limit}-byte match span limit")
            }
            Self::StreamCarryExceeded { limit } => {
                write!(f, "a detector hit or context exceeds the streaming carry window of {limit} bytes")
            }
        }
    }
}

impl std::error::Error for ScanError {}

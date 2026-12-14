//! Why a scan failed, and the limits that make it fail.

use std::fmt;
use std::ops::Range;

use crate::report::Kind;

/// Bounds on what one [`Scanner::scan`](crate::Scanner::scan) call accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest input, in bytes. A longer one fails with [`ScanError::InputTooLarge`].
    pub max_input_bytes: usize,
}

impl Limits {
    /// 64 MiB: far above any transcript or diff, and small enough that a scan's buffers (input,
    /// output and hits) fit in memory on a 32-bit target.
    pub const DEFAULT_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_input_bytes: Self::DEFAULT_MAX_INPUT_BYTES }
    }
}

/// Why a scan returned no output. It never holds any byte of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanError {
    /// The input is longer than [`Limits::max_input_bytes`].
    InputTooLarge { len: usize, limit: usize },
    /// A detector returned an empty range or one outside the input: a bug in that detector.
    InvalidHit { kind: Kind, range: Range<usize>, input_len: usize },
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { len, limit } => {
                write!(f, "input is {len} bytes, over the scan limit of {limit} bytes")
            }
            Self::InvalidHit { kind, range, input_len } => {
                write!(f, "detector {kind} returned the range {}..{} for an input of {input_len} bytes", range.start, range.end)
            }
        }
    }
}

impl std::error::Error for ScanError {}

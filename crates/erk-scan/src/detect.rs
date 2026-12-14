//! Detectors: each finds the byte ranges of one family of secrets.

use std::ops::Range;

use crate::report::Kind;

/// One thing a detector found: what it is and where, as a byte range of the input.
///
/// A context detector (`password=...`) gives the range of the value only, so the key stays in the
/// output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub kind: Kind,
    pub range: Range<usize>,
}

/// Finds secrets of some kinds in the input.
///
/// A detector pushes a [`Hit`] for each secret it finds onto `hits`; order does not matter and hits
/// may overlap. Every range must be non-empty and inside `input`, or the scan fails with
/// [`ScanError::InvalidHit`](crate::ScanError::InvalidHit). A detector must not panic on any input.
pub trait Detector: Send + Sync {
    fn detect(&self, input: &[u8], hits: &mut Vec<Hit>);
}

/// The detectors [`Scanner::default`](crate::Scanner) runs, one per line.
pub fn builtin() -> Vec<Box<dyn Detector>> {
    Vec::new()
}

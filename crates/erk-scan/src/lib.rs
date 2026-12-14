//! The scanner and redaction core: bytes in, redacted bytes and a [`Report`] out.
//!
//! ```text
//! let scan = Scanner::default().scan(input)?;
//! send(&scan.redacted);            // the input with each secret replaced by a placeholder
//! show(scan.report.findings());    // what was found and where; never the secret
//! ```
//!
//! erk is a best effort, not a guarantee: a secret no detector knows passes through unchanged.
//!
//! # What goes in and what comes out
//!
//! - **Input** is bytes, so logs, diffs and files that are not valid UTF-8 scan as they are. Text is
//!   `text.as_bytes()`.
//! - **Output** is a [`Scan`]: [`Scan::redacted`], the input with every hit replaced by its
//!   placeholder, and [`Scan::report`]. When the input is valid UTF-8 the output is too: a hit that
//!   starts or ends inside a character is widened to the whole character.
//! - **The report** lists each [`Finding`]: its [`Kind`], its byte range in the input and its
//!   [`Placeholder`]. It holds no bytes of the input. A `Kind` is a `&'static str` fixed at compile
//!   time and a placeholder is built from the kind alone, so no part of a secret can reach it.
//! - **Overlapping hits** become one finding covering their union, with the kind of the hit that
//!   starts first (the longest, on a tie).
//!
//! # Errors and limits
//!
//! [`Scanner::scan`] fails closed: on an error it returns no output at all, so a caller can never
//! send text that was only partly scanned. The errors ([`ScanError`]) are:
//!
//! - [`ScanError::InputTooLarge`]: the input is longer than [`Limits::max_input_bytes`]. The
//!   default is [`Limits::DEFAULT_MAX_INPUT_BYTES`]; a caller with more splits the input or raises
//!   the limit with [`Scanner::with_limits`].
//! - [`ScanError::InvalidHit`]: a detector returned a range that is empty or outside the input, a
//!   bug in that detector. The error names the detector's kind and the range, not the input.
//!
//! Scanning does no I/O, starts no threads and needs no async runtime.

#![deny(clippy::arithmetic_side_effects)]

mod detect;
mod error;
mod report;
mod scan;

pub use detect::{Detector, Hit, builtin};
pub use error::{Limits, ScanError};
pub use report::{Finding, Kind, Placeholder, Report};
pub use scan::{Scan, Scanner};

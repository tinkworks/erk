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
//! - **The report** lists each [`Finding`]: its [`Kind`], its byte range in the input, its
//!   [`Placeholder`], and its [`label`](Finding::label) when a known-secret matcher found it (the
//!   user-chosen label; `None` for every other kind). It holds no bytes of the input: a label was
//!   chosen by the user at enrollment, not read from the input. A [`Kind`] is made only from a
//!   [`KindName`] type, whose name is an associated `const`, and the scanner (not the detector)
//!   stamps each hit with its detector's kind. A name that can only come from a `const` initializer
//!   cannot come from the input, so no part of a secret can reach the report.
//! - **A placeholder** is `[ERK:<kind>:<digest>]`, such as `[ERK:github-pat:3f9a0c21]`: the kind,
//!   then eight hex digits of a keyed digest of the secret. A known hit from a
//!   [`Matcher`] has kind `known`, placeholder `[ERK:known:<digest>]` and the
//!   entry's label in the report rather than in the placeholder. The key is random, drawn when the
//!   [`Scanner`] is built and never shown, so without it the digest reveals neither the secret nor
//!   its length (every placeholder of a kind is as long). Within one scanner the digest links equal
//!   secrets, and anyone who can scan chosen text with that scanner and see the output can confirm
//!   a guess: do not share one long-lived [`Scanner`] across users or trust boundaries, but use a
//!   new one per run or per user. One scanner is one run: the same secret gets the same placeholder in every scan of it, and two different
//!   secrets share a digest with odds of 1 in 2^32 (some two of 1,000 different secrets, about 1 in
//!   8,600). The detectors never read a placeholder as a secret, and a scan reads its own output
//!   again until a pass finds nothing new (a redaction can show a detector a secret it missed), so
//!   redacting twice changes nothing.
//! - **Overlapping hits** become one finding covering their union, with the kind and label of the
//!   hit that starts first (the longest, on a tie; of hits with the same range, the earlier
//!   detector's), and one placeholder, whose digest is of the union. So a known hit merged into an
//!   earlier or longer hit of another kind has no label, and of the same secret under two labels
//!   the first label in the matcher's sorted order (then detector order) wins. Touching hits stay
//!   separate.
//!
//! # Errors and limits
//!
//! [`Scanner::scan`] fails closed: on an error it returns no output at all, so a caller can never
//! send text that was only partly scanned. The errors ([`ScanError`]) are:
//!
//! - [`ScanError::InputTooLarge`]: the input is longer than [`Limits::max_input_bytes`]. The
//!   default is [`Limits::DEFAULT_MAX_INPUT_BYTES`]; raise it with [`Scanner::with_limits`]. Do not
//!   split a larger input into pieces to scan one by one: a secret that crosses a split is in
//!   neither piece and is missed, and passes through unredacted. To scan input that arrives in
//!   chunks, use [`Scanner::stream`] ([`StreamScanner`]): it carries bounded state and gives the
//!   same redacted bytes as a whole-input scan.
//! - [`ScanError::TooManyHits`]: the detectors reported more than [`Limits::max_hits`] hits in all
//!   (default [`Limits::DEFAULT_MAX_HITS`]). Each detector appends to its own [`Hits`], so none can
//!   remove another's.
//! - [`ScanError::InvalidHit`]: a detector returned a range that is empty or outside the input, a
//!   bug in that detector. The error names the detector's kind and the range, not the input.
//! - [`ScanError::Unsettled`]: the last of [`MAX_PASSES`] passes over the scan's own output still
//!   found a new secret, so redacting the output again could change it.
//! - [`ScanError::MergedFindingTooLarge`]: fixed-point redaction merged or widened a finding past
//!   the bounded match span (two largest single-pass detector spans plus a known-secret bridge),
//!   so the scan failed closed with no output instead of reporting a finding the streaming trail
//!   margin cannot cover.
//! - [`ScanError::StreamCarryExceeded`]: a streaming scan's full carry window could not emit
//!   safely because a detector reported a hit or read context wider than the window allows,
//!   including a merged finding past the match-span cap. The built-in detectors and the
//!   known-secret matcher are bounded (context/entropy values and tokens over their 64 KiB caps
//!   are no hit); a custom [`Detector`] must report bounded spans within [`STREAM_CARRY_BYTES`].
//!   Earlier stream output cannot be retracted: stop on the error.
//!
//! Scanning does no I/O, starts no threads and needs no async runtime.

#![deny(clippy::arithmetic_side_effects)]

mod anchors;
mod blocks;
mod classifier;
mod context;
mod detect;
mod digest;
mod entropy;
mod error;
mod formats;
pub mod hook;
pub mod known;
mod report;
mod report_doc;
mod scan;
mod stream;
#[cfg(test)]
mod test_time;
mod work;

pub use blocks::Blocks;
pub use classifier::{
    CONTEXT_BYTES, Classifier, ClassifyError, Context, Decision, DecisionPolicy, FeatureContribution, Verdict, classify_decision,
};
pub use context::Field;
pub use detect::{Detector, Hits, builtin, builtin_with_classifier, builtin_with_harmless};
pub use error::{Limits, ScanError};
pub use known::{
    EnrollError, Entry, Harmless, KEY_LEN, Key, KeyError, Known, KnownHit, MAX_SECRET_LEN, MIN_SECRET_LEN, Matcher, MatcherError, Record,
    RecordError, TAG_LEN, WINDOW_LEN, enroll,
};
pub use report::{Finding, Kind, KindName, Placeholder, REPORT_JSON_VERSION, Report};
pub use report_doc::{
    CUT_MARK, DocFinding, MAX_FINDINGS, MAX_LABEL_BYTES, MAX_REPORT_BYTES, MAX_TEXT_BYTES, Position, ReadError, ReportDoc, UNSCANNED,
};
pub use scan::{MAX_PASSES, Scan, Scanner};
pub use stream::{STREAM_CARRY_BYTES, StreamScanner};

/// The bytes the scanner's reading helpers looked at on this thread while `run` ran. For this
/// repository's benchmarks, not part of the API: what is counted changes with the scanner's insides.
#[cfg(feature = "work-count")]
#[doc(hidden)]
pub fn bytes_read(run: impl FnOnce()) -> usize {
    work::of(run)
}

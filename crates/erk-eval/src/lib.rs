//! Measures erk over a corpus: recall and precision per detector and overall, and the false
//! positive rate per megabyte of ordinary text. See `docs/evals.md`.
//!
//! The seed corpus is small and synthetic (issue #23 builds the realistic one). Positives are
//! generated at run time from the specs in `corpus/seed.jsonl`: random secrets in the shape of a
//! provider's format, never a real key, and never written to a file, a log or a report. Negatives
//! are the repository's own docs and source.

pub mod baseline;
pub mod candidates;
pub mod corpus;
pub mod eval;
pub mod real_corpus;
pub mod realtext;
pub mod rng;

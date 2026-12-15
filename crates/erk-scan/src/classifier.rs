//! The seam between the entropy detector and a local tot decision model (design in
//! `docs/tot-classifier.md`).
//!
//! A [`Classifier`] takes one candidate token and bounded surrounding [`Context`] and returns a
//! [`Decision`]: a calibrated probability that the candidate is a secret, a confidence, and static
//! feature contributions. It is pure, synchronous, deterministic, `Send + Sync`, and does no I/O
//! or network work. No model is required: with no classifier attached the entropy detector behaves
//! exactly as it does without this module.
//!
//! [`classify_decision`] turns a result and a [`DecisionPolicy`] into a [`Verdict`]. Any error, an
//! invalid decision, a low-confidence decision, or an invalid policy keeps the detector's hit (it is
//! redacted): abstaining never drops a possible secret. Only the entropy detector consults a
//! classifier; provider-format, context and known-secret hits are never gated by a model.

use std::fmt;
use std::ops::Range;

/// The default bound on context bytes kept on each side of a candidate: 256 bytes per side.
///
/// 256 is inside the agreed 256 to 512 byte recommendation and bounds what a model reads on every
/// candidate. Callers can pass another bound to [`Context::around`].
pub const CONTEXT_BYTES: usize = 256;

/// The bytes around a candidate that a classifier may read: at most the caller's bound on each
/// side, plus whether anything on that side was left out.
///
/// `before` and `after` are borrowed from the scanned input, so building a context allocates
/// nothing. `kind` is the detector's static kind name (`"high-entropy"`), never input bytes. The
/// flags are true when bytes existed on that side beyond the bound.
///
/// The context is local raw text and may itself hold other secrets. A classifier must not copy
/// candidate or context bytes into its [`Decision`] explanation or its [`ClassifyError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context<'a> {
    /// Up to the context bound of bytes before the candidate, ending at its start.
    pub before: &'a [u8],
    /// Up to the context bound of bytes after the candidate, starting at its end.
    pub after: &'a [u8],
    /// The detector's static kind name, for example `"high-entropy"`.
    pub kind: &'static str,
    /// True when more bytes existed before the kept `before` slice.
    pub truncated_before: bool,
    /// True when more bytes existed after the kept `after` slice.
    pub truncated_after: bool,
}

impl<'a> Context<'a> {
    /// Builds the context around `range` in `input`, keeping at most `max_each` bytes on each
    /// side and setting the truncation flags when bytes were omitted.
    ///
    /// `range` is clamped to `input`; a reversed or out-of-range range never panics. The slices
    /// borrow `input`.
    pub fn around(input: &'a [u8], range: Range<usize>, kind: &'static str, max_each: usize) -> Self {
        let start = range.start.min(input.len());
        let end = range.end.min(input.len()).max(start);
        let before_start = start.saturating_sub(max_each);
        let before = input.get(before_start..start).unwrap_or_default();
        let after_end = end.saturating_add(max_each).min(input.len());
        let after = input.get(end..after_end).unwrap_or_default();
        Self { before, after, kind, truncated_before: before_start > 0, truncated_after: after_end < input.len() }
    }
}

/// One static feature name and its finite contribution to a decision's score.
///
/// `feature` is a compile-time feature name from the model (`"entropy"`, `"context"`), never
/// candidate or context bytes. `contribution` is model-defined additive evidence (often a log-odds
/// term); it must be finite. Explanation is for local diagnostics and tests; the scanner does not
/// put it in a [`Report`](crate::Report).
#[derive(Clone, Debug, PartialEq)]
pub struct FeatureContribution {
    /// A static feature name; never input bytes.
    pub feature: &'static str,
    /// Finite model-defined evidence contributed by the feature.
    pub contribution: f32,
}

/// What a classifier thinks of one candidate.
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    /// Calibrated probability that the candidate is a secret, in `0.0..=1.0`.
    pub score: f32,
    /// Confidence in `score`, in `0.0..=1.0`; `0.0` is no confidence and `1.0` is certain.
    pub confidence: f32,
    /// Static feature contributions; may be empty. Never holds candidate or context bytes.
    pub explanation: Vec<FeatureContribution>,
}

impl Decision {
    /// Checks that `score` and `confidence` are finite and in `0.0..=1.0` and every feature
    /// contribution is finite. An invalid decision is treated as an abstention (the hit is kept).
    pub fn validate(&self) -> Result<(), ClassifyError> {
        if !in_unit_interval(self.score) {
            return Err(ClassifyError::InvalidScore);
        }
        if !in_unit_interval(self.confidence) {
            return Err(ClassifyError::InvalidConfidence);
        }
        if self.explanation.iter().any(|feature| !feature.contribution.is_finite()) {
            return Err(ClassifyError::NonFiniteContribution);
        }
        Ok(())
    }
}

/// A finite number in `0.0..=1.0`.
fn in_unit_interval(value: f32) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

/// A classifier failure. Every variant is static or holds only a static reason tag, so an error
/// can never contain candidate or context bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassifyError {
    /// The decision's `score` is not finite or is outside `0.0..=1.0`.
    InvalidScore,
    /// The decision's `confidence` is not finite or is outside `0.0..=1.0`.
    InvalidConfidence,
    /// A feature contribution is not finite.
    NonFiniteContribution,
    /// A [`DecisionPolicy`] threshold is not finite or is outside `0.0..=1.0`.
    InvalidThreshold,
    /// The model is not loaded or cannot answer.
    ModelUnavailable,
    /// The model failed for another reason. `reason` is a static tag (for example `"model error"`),
    /// never candidate or context bytes.
    Failed {
        /// A static, non-secret reason tag.
        reason: &'static str,
    },
}

impl fmt::Display for ClassifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScore => f.write_str("classifier decision score is not a finite number in 0..=1"),
            Self::InvalidConfidence => f.write_str("classifier decision confidence is not a finite number in 0..=1"),
            Self::NonFiniteContribution => f.write_str("classifier explanation has a non-finite feature contribution"),
            Self::InvalidThreshold => f.write_str("decision policy threshold is not a finite number in 0..=1"),
            Self::ModelUnavailable => f.write_str("classifier model is not available"),
            Self::Failed { reason } => write!(f, "classifier failed: {reason}"),
        }
    }
}

impl std::error::Error for ClassifyError {}

/// A local decision model.
///
/// Implementations must be pure and synchronous (no async, no I/O, no network), deterministic for
/// the same candidate and context, `Send + Sync`, and must not panic on any bytes. They run on the
/// user's machine; nothing is sent out. `model_id` and `model_version` are stable, non-secret
/// identifiers. A candidate or context byte must never be copied into the returned [`Decision`]
/// explanation or [`ClassifyError`].
///
/// The entropy detector catches panics from a classifier and treats them as an abstention (the hit
/// is kept), but a model must still not rely on that.
pub trait Classifier: Send + Sync {
    /// The model's identifier, a stable non-secret string such as `"tot-entropy"`.
    fn model_id(&self) -> &str;

    /// The model's version, a stable non-secret string.
    fn model_version(&self) -> &str;

    /// Classifies `candidate` with its bounded `context`. Pure, deterministic and local.
    fn classify(&self, candidate: &[u8], context: &Context<'_>) -> Result<Decision, ClassifyError>;
}

/// When a classifier may suppress an entropy detector hit.
///
/// The defaults are provisional recommendations for issue #27; the operating point is decided with
/// the owner in tot#13 and may be updated by issue #28. They can be overridden per detector with
/// [`DecisionPolicy::new`] or by setting the public fields.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DecisionPolicy {
    /// Keep (redact) the detector's hit when `score >= keep_at_or_above`.
    ///
    /// The default is `0.10`, an asymmetric-cost operating point for a 10:1 false-negative to
    /// false-positive cost ratio: the scanner keeps a hit unless the model thinks the candidate is
    /// very unlikely to be a secret.
    pub keep_at_or_above: f32,
    /// Minimum `confidence` in `0.0..=1.0` required to suppress a hit whose score is below
    /// `keep_at_or_above`. Lower-confidence decisions abstain and keep the hit.
    pub min_suppress_confidence: f32,
}

impl DecisionPolicy {
    /// The documented defaults: keep at score `0.10` or above, and require confidence `0.75` to
    /// suppress a lower score.
    pub const DEFAULT: Self = Self { keep_at_or_above: 0.10, min_suppress_confidence: 0.75 };

    /// A policy with explicit thresholds; invalid thresholds keep every hit (see
    /// [`Self::validate`]).
    pub const fn new(keep_at_or_above: f32, min_suppress_confidence: f32) -> Self {
        Self { keep_at_or_above, min_suppress_confidence }
    }

    /// Checks that both thresholds are finite and in `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), ClassifyError> {
        if !in_unit_interval(self.keep_at_or_above) || !in_unit_interval(self.min_suppress_confidence) {
            return Err(ClassifyError::InvalidThreshold);
        }
        Ok(())
    }
}

impl Default for DecisionPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What the policy decides for a detector hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Keep the detector's hit: the candidate stays redacted.
    Keep,
    /// Suppress the detector's hit: the model confidently says the candidate is not a secret.
    Suppress,
}

/// Maps a classifier outcome and policy to a [`Verdict`], abstaining to [`Verdict::Keep`] on any
/// error, invalid decision, invalid policy, or low-confidence score in the gray band.
///
/// Order: an error or invalid decision/policy keeps the hit; a score at or above
/// `keep_at_or_above` keeps it; otherwise a confidence at or above `min_suppress_confidence`
/// suppresses it, and anything less keeps it.
pub fn classify_decision(outcome: Result<Decision, ClassifyError>, policy: &DecisionPolicy) -> Verdict {
    let Ok(decision) = outcome else {
        return Verdict::Keep;
    };
    if decision.validate().is_err() || policy.validate().is_err() {
        return Verdict::Keep;
    }
    if decision.score >= policy.keep_at_or_above {
        Verdict::Keep
    } else if decision.confidence >= policy.min_suppress_confidence {
        Verdict::Suppress
    } else {
        Verdict::Keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(score: f32, confidence: f32) -> Decision {
        Decision {
            score,
            confidence,
            explanation: vec![
                FeatureContribution { feature: "entropy", contribution: 0.25 },
                FeatureContribution { feature: "context", contribution: -0.10 },
            ],
        }
    }

    #[test]
    fn decision_validation_checks_finite_unit_range_and_contributions() {
        assert_eq!(decision(0.0, 0.0).validate(), Ok(()));
        assert_eq!(decision(1.0, 1.0).validate(), Ok(()));
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 1.01] {
            assert_eq!(decision(bad, 0.5).validate(), Err(ClassifyError::InvalidScore), "{bad:?}");
            assert_eq!(decision(0.5, bad).validate(), Err(ClassifyError::InvalidConfidence), "{bad:?}");
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut invalid = decision(0.5, 0.5);
            invalid.explanation.push(FeatureContribution { feature: "bad", contribution: bad });
            assert_eq!(invalid.validate(), Err(ClassifyError::NonFiniteContribution), "{bad:?}");
        }
    }

    #[test]
    fn context_around_keeps_bounded_sides_and_reports_truncation() {
        let input: Vec<u8> = (0..=255u8).collect();
        let context = Context::around(&input, 100..110, "high-entropy", 8);
        assert_eq!(context.before, &input[92..100]);
        assert_eq!(context.after, &input[110..118]);
        assert!(context.truncated_before && context.truncated_after);
        assert_eq!(context.kind, "high-entropy");

        let context = Context::around(&input, 0..10, "high-entropy", 8);
        assert!(context.before.is_empty() && !context.truncated_before);
        assert_eq!(context.after, &input[10..18]);
        assert!(context.truncated_after);

        let context = Context::around(&input, 250..256, "high-entropy", 8);
        assert_eq!(context.before, &input[242..250]);
        assert!(context.truncated_before);
        assert!(context.after.is_empty() && !context.truncated_after);

        let context = Context::around(&input, 10..20, "high-entropy", 0);
        assert!(context.before.is_empty() && context.after.is_empty());
        assert!(context.truncated_before && context.truncated_after);

        for (start, end) in [(200usize, 100usize), (300, 400), (10, 300)] {
            let context = Context::around(&input, start..end, "high-entropy", 4);
            assert!(context.before.len() <= 4 && context.after.len() <= 4);
        }
        let empty = Context::around(&[], 5..9, "high-entropy", 16);
        assert!(empty.before.is_empty() && empty.after.is_empty());
        assert!(!empty.truncated_before && !empty.truncated_after);
    }

    #[test]
    fn policy_boundaries_and_abstentions() {
        let policy = DecisionPolicy::DEFAULT;
        assert_eq!(policy, DecisionPolicy::new(0.10, 0.75));
        assert_eq!(policy.validate(), Ok(()));
        assert_eq!(classify_decision(Ok(decision(0.10, 1.0)), &policy), Verdict::Keep);
        assert_eq!(classify_decision(Ok(decision(0.50, 1.0)), &policy), Verdict::Keep);
        assert_eq!(classify_decision(Ok(decision(1.0, 1.0)), &policy), Verdict::Keep);
        assert_eq!(classify_decision(Ok(decision(0.0999, 1.0)), &policy), Verdict::Suppress);
        assert_eq!(classify_decision(Ok(decision(0.0, 0.75)), &policy), Verdict::Suppress);
        assert_eq!(classify_decision(Ok(decision(0.0, 0.7499)), &policy), Verdict::Keep);

        let invalid = [
            decision(f32::NAN, 0.99),
            decision(0.01, f32::NAN),
            decision(f32::INFINITY, 0.99),
            decision(-0.01, 0.99),
            decision(1.01, 0.99),
            decision(0.01, -0.01),
            decision(0.01, 1.01),
            Decision { score: 0.01, confidence: 0.99, explanation: vec![FeatureContribution { feature: "bad", contribution: f32::NAN }] },
        ];
        for decision in invalid {
            assert_eq!(classify_decision(Ok(decision), &policy), Verdict::Keep);
        }
        assert_eq!(classify_decision(Err(ClassifyError::ModelUnavailable), &policy), Verdict::Keep);
        assert_eq!(classify_decision(Err(ClassifyError::Failed { reason: "model error" }), &policy), Verdict::Keep);
    }

    #[test]
    fn policy_is_configurable_and_an_invalid_policy_keeps_the_hit() {
        let strict = DecisionPolicy::new(0.50, 0.90);
        assert_eq!(strict.validate(), Ok(()));
        assert_eq!(classify_decision(Ok(decision(0.30, 0.95)), &strict), Verdict::Suppress);
        assert_eq!(classify_decision(Ok(decision(0.30, 0.85)), &strict), Verdict::Keep);
        assert_eq!(classify_decision(Ok(decision(0.50, 1.0)), &strict), Verdict::Keep);
        assert_eq!(classify_decision(Ok(decision(0.30, 0.95)), &DecisionPolicy::DEFAULT), Verdict::Keep);

        for invalid in [
            DecisionPolicy::new(f32::NAN, 0.75),
            DecisionPolicy::new(0.10, f32::INFINITY),
            DecisionPolicy::new(-0.10, 0.75),
            DecisionPolicy::new(0.10, 1.10),
            DecisionPolicy::new(1.10, 0.75),
        ] {
            assert_eq!(invalid.validate(), Err(ClassifyError::InvalidThreshold));
            assert_eq!(classify_decision(Ok(decision(0.0, 1.0)), &invalid), Verdict::Keep);
        }
    }

    #[test]
    fn classify_errors_are_display_and_std_error_without_input_bytes() {
        let errors = [
            ClassifyError::InvalidScore,
            ClassifyError::InvalidConfidence,
            ClassifyError::NonFiniteContribution,
            ClassifyError::InvalidThreshold,
            ClassifyError::ModelUnavailable,
            ClassifyError::Failed { reason: "model error" },
        ];
        for error in errors {
            assert!(!error.to_string().is_empty(), "{error:?}");
            let _: &dyn std::error::Error = &error;
        }
        assert_eq!(ClassifyError::Failed { reason: "model error" }.to_string(), "classifier failed: model error");
    }

    #[test]
    fn the_classifier_trait_is_object_safe_and_send_sync() {
        struct Echo {
            id: &'static str,
            version: &'static str,
        }

        impl Classifier for Echo {
            fn model_id(&self) -> &str {
                self.id
            }

            fn model_version(&self) -> &str {
                self.version
            }

            fn classify(&self, candidate: &[u8], context: &Context<'_>) -> Result<Decision, ClassifyError> {
                let score = if candidate.is_empty() { 0.0 } else { 1.0 };
                let contribution = if context.kind == "high-entropy" { 1.0 } else { 0.0 };
                Ok(Decision { score, confidence: 1.0, explanation: vec![FeatureContribution { feature: "kind", contribution }] })
            }
        }

        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn Classifier>();

        let classifier: Box<dyn Classifier> = Box::new(Echo { id: "echo", version: "0.1" });
        assert_eq!(classifier.model_id(), "echo");
        assert_eq!(classifier.model_version(), "0.1");
        let context = Context { before: b"before", after: b"after", kind: "high-entropy", truncated_before: false, truncated_after: false };
        let result = classifier.classify(b"candidate", &context).expect("classifies");
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.score, 1.0);
    }

    mod props {
        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        /// Any bytes, range and bound: context slices stay within the bound, match the input and
        /// flags agree with what was left out; never panics.
        #[test]
        fn context_around_is_bounded_and_consistent_on_any_input() {
            property(
                (gens::bytes_len(0..=128), gens::usize_range(0..=140), gens::usize_range(0..=140), gens::usize_range(0..=140)),
                |_cx, (input, start, end, max): (Vec<u8>, usize, usize, usize)| {
                    let context = Context::around(&input, start..end, "high-entropy", max);
                    let start = start.min(input.len());
                    let end = end.min(input.len()).max(start);
                    let before_start = start.saturating_sub(max);
                    let after_end = end.saturating_add(max).min(input.len());
                    prop_assert_eq!(context.before, &input[before_start..start]);
                    prop_assert_eq!(context.after, &input[end..after_end]);
                    prop_assert!(context.before.len() <= max);
                    prop_assert!(context.after.len() <= max);
                    prop_assert_eq!(context.truncated_before, before_start > 0);
                    prop_assert_eq!(context.truncated_after, after_end < input.len());
                    prop_assert_eq!(context.kind, "high-entropy");
                },
            )
            .check();
        }

        /// Any finite or non-finite scores, confidences and thresholds: the policy never panics;
        /// invalid values keep the hit, valid ones follow the documented rule.
        #[test]
        fn classify_decision_follows_the_policy_on_any_floats() {
            property(
                (gens::f32(), gens::f32(), gens::f32(), gens::f32(), gens::bool()),
                |_cx, (score, confidence, keep, min_conf, valid_contribution): (f32, f32, f32, f32, bool)| {
                    let contribution = if valid_contribution { 0.5 } else { f32::NAN };
                    let decision = Decision { score, confidence, explanation: vec![FeatureContribution { feature: "f", contribution }] };
                    let policy = DecisionPolicy::new(keep, min_conf);
                    let verdict = classify_decision(Ok(decision.clone()), &policy);
                    if decision.validate().is_err() || policy.validate().is_err() {
                        prop_assert_eq!(verdict, Verdict::Keep);
                    } else if score >= keep {
                        prop_assert_eq!(verdict, Verdict::Keep);
                    } else if confidence >= min_conf {
                        prop_assert_eq!(verdict, Verdict::Suppress);
                    } else {
                        prop_assert_eq!(verdict, Verdict::Keep);
                    }
                },
            )
            .check();
        }
    }
}

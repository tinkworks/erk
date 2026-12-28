//! Evaluation over the #23 corpus (`corpus/items.jsonl`, materialized at run time by
//! `scripts/corpus.py generate`).
//!
//! The corpus holds full documents labeled `secret` (with a `secret_kind` and byte range) or
//! `not-secret`. This module parses that JSONL into the same [`Positive`]/negative shapes the seed
//! eval uses, so the existing per-detector recall, precision and false-positive counting applies
//! unchanged. It can run with no classifier (before) or with an optional classifier attached to
//! entropy candidates through `erk_scan::builtin_with_classifier` (after). `make eval` does not
//! use this module and its baseline stays unchanged.
#![deny(clippy::arithmetic_side_effects)]

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use erk_scan::{Classifier, ClassifyError, Context, Decision, DecisionPolicy, Detector, ScanError, builtin, builtin_with_classifier};
use serde::Deserialize;

use crate::corpus::Positive;
use crate::eval::{Negatives, Results, evaluate, false_positives_per_mb, render};

/// One parsed corpus: positives with their secret byte range and negatives with their item id.
#[derive(Clone, Debug)]
pub struct Corpus {
    pub positives: Vec<Positive>,
    pub negatives: Vec<(PathBuf, Vec<u8>)>,
}

#[derive(Deserialize)]
struct RawItem {
    id: String,
    kind: String,
    label: String,
    secret_kind: Option<String>,
    secret_start: Option<usize>,
    secret_end: Option<usize>,
    text: String,
    repo: Option<String>,
    commit: Option<String>,
}

/// One checked line of a materialized corpus.
#[derive(Clone, Debug)]
pub struct Item {
    pub id: String,
    /// `transcript`, `diff`, `log` or `config`.
    pub kind: String,
    pub text: Vec<u8>,
    /// The secret's detector kind and byte range; `None` for a not-secret item.
    pub secret: Option<(String, Range<usize>)>,
    /// The repository and commit of a slice of real text; `None` for a generated item.
    pub real: Option<(String, String)>,
}

/// Parses materialized `items.jsonl` text, one [`Item`] a line.
///
/// Malformed JSON, unknown labels or missing or out-of-range secret fields fail with a message
/// naming only the line and reason, never the document text.
pub fn parse_items(text: &str) -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_no = index.saturating_add(1);
        let item: RawItem = serde_json::from_str(line).map_err(|err| format!("corpus line {line_no}: {err}"))?;
        if !matches!(item.kind.as_str(), "transcript" | "diff" | "log" | "config") {
            return Err(format!("corpus line {line_no}: unknown item kind"));
        }
        if item.id.is_empty() {
            return Err(format!("corpus line {line_no}: item id is empty"));
        }
        let real = match (item.repo, item.commit) {
            (Some(repo), Some(commit)) => Some((repo, commit)),
            (None, None) => None,
            _ => return Err(format!("corpus line {line_no}: repo and commit go together")),
        };
        let text = item.text.into_bytes();
        let secret = match item.label.as_str() {
            "secret" => {
                let kind = item.secret_kind.ok_or_else(|| format!("corpus line {line_no}: secret item needs secret_kind"))?;
                if kind.is_empty() {
                    return Err(format!("corpus line {line_no}: secret_kind is empty"));
                }
                let start = item.secret_start.ok_or_else(|| format!("corpus line {line_no}: secret item needs secret_start"))?;
                let end = item.secret_end.ok_or_else(|| format!("corpus line {line_no}: secret item needs secret_end"))?;
                if start >= end || end > text.len() {
                    return Err(format!("corpus line {line_no}: secret range is out of bounds"));
                }
                Some((kind, start..end))
            }
            "not-secret" => {
                if item.secret_kind.is_some() || item.secret_start.is_some() || item.secret_end.is_some() {
                    return Err(format!("corpus line {line_no}: not-secret item has secret fields"));
                }
                None
            }
            _ => return Err(format!("corpus line {line_no}: unknown label")),
        };
        items.push(Item { id: item.id, kind: item.kind, text, secret, real });
    }
    Ok(items)
}

/// Parses materialized `items.jsonl` text into [`Corpus`], with the errors of [`parse_items`].
pub fn parse_corpus(text: &str) -> Result<Corpus, String> {
    let mut positives = Vec::new();
    let mut negatives = Vec::new();
    for item in parse_items(text)? {
        match item.secret {
            Some((kind, secret)) => positives.push(Positive { kind, text: item.text, secret }),
            None => negatives.push((PathBuf::from(item.id), item.text)),
        }
    }
    Ok(Corpus { positives, negatives })
}

/// Reads and parses a materialized corpus file.
pub fn read_corpus(path: &Path) -> Result<Corpus, String> {
    let text = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    parse_corpus(&text)
}

/// Shares one loaded classifier across the scanners the eval builds (full and per-kind).
struct SharedClassifier(Arc<dyn Classifier>);

impl Classifier for SharedClassifier {
    fn model_id(&self) -> &str {
        self.0.model_id()
    }

    fn model_version(&self) -> &str {
        self.0.model_version()
    }

    fn classify(&self, candidate: &[u8], context: &Context<'_>) -> Result<Decision, ClassifyError> {
        self.0.classify(candidate, context)
    }
}

/// The built-in detectors, optionally with `classifier` attached to entropy only.
pub fn builtin_detectors(classifier: Option<&Arc<dyn Classifier>>, policy: DecisionPolicy) -> Vec<Box<dyn Detector>> {
    match classifier {
        Some(classifier) => builtin_with_classifier(Box::new(SharedClassifier(Arc::clone(classifier))), policy),
        None => builtin(),
    }
}

/// Evaluates the corpus with the built-in detectors, optionally filtered through `classifier`,
/// using the same per-detector recall, precision and false-positive counting as `make eval`.
pub fn evaluate_corpus(classifier: Option<&Arc<dyn Classifier>>, corpus: &Corpus, policy: DecisionPolicy) -> Result<Results, ScanError> {
    evaluate(&|| builtin_detectors(classifier, policy), &corpus.positives, &corpus.negatives)
}

/// The decision policy equivalent to tot's operating margin threshold: keep a candidate when its
/// margin is at or above `threshold`, i.e. when `score >= logistic(threshold)`, suppressing every
/// lower score regardless of confidence (confidence floor `0.0`). This lets the eval reproduce
/// tot's recommended operating points directly. Rejects a non-finite threshold.
#[expect(
    clippy::cast_possible_truncation,
    reason = "tot's margin threshold maps to a score in 0..=1 narrowed to erk's f32 policy threshold"
)]
pub fn decision_policy_for_margin(threshold: f64) -> Result<DecisionPolicy, String> {
    if !threshold.is_finite() {
        return Err(format!("margin threshold {threshold} is not finite"));
    }
    let score = (1.0 / (1.0 + (-threshold).exp())) as f32;
    let policy = DecisionPolicy::new(score, 0.0);
    policy.validate().map_err(|err| err.to_string())?;
    Ok(policy)
}

/// The `erk-eval corpus` table: classifier/model header, per-detector rows (including `overall`),
/// overall false positives per MB of negative documents, and a separate high-entropy detector
/// false-positive line on those negatives. `margin_threshold` is printed in the header when the
/// policy was derived from tot's operating margin threshold.
pub fn render_corpus(
    results: &Results,
    classifier: Option<&Arc<dyn Classifier>>,
    policy: DecisionPolicy,
    margin_threshold: Option<f64>,
) -> String {
    let mut out = String::new();
    match classifier {
        Some(classifier) => {
            let margin = margin_threshold.map_or_else(String::new, |value| format!(" margin_threshold={value}"));
            out.push_str(&format!(
                "classifier: model_id={} model_version={} keep_at_or_above={} min_suppress_confidence={}{margin}\n",
                classifier.model_id(),
                classifier.model_version(),
                policy.keep_at_or_above,
                policy.min_suppress_confidence
            ));
        }
        None => out.push_str("classifier: none\n"),
    }
    out.push_str(&render(results));
    let entropy_fp = results.detectors.get("high-entropy").map_or(0, |counts| counts.false_findings);
    let entropy_negatives = Negatives { findings: entropy_fp, ..results.negatives };
    out.push_str(&format!(
        "high-entropy detector false positives on negatives: {} in {:.3} MB = {:.2} per MB\n",
        entropy_fp,
        results.negatives.bytes as f64 / 1_048_576.0,
        false_positives_per_mb(&entropy_negatives),
    ));
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use erk_scan::{FeatureContribution, Verdict, classify_decision};

    #[test]
    fn parses_secret_and_not_secret_items_and_rejects_bad_shapes() {
        let text = concat!(
            "{\"id\":\"a\",\"kind\":\"log\",\"label\":\"secret\",\"secret_kind\":\"high-entropy\",",
            "\"secret_start\":2,\"secret_end\":6,\"text\":\"x abcdef\"}\n",
            "{\"id\":\"b\",\"kind\":\"config\",\"label\":\"not-secret\",\"secret_kind\":null,",
            "\"secret_start\":null,\"secret_end\":null,\"text\":\"plain\"}\n"
        );
        let corpus = parse_corpus(text).expect("valid corpus");
        assert_eq!(corpus.positives.len(), 1);
        assert_eq!(corpus.positives[0].kind, "high-entropy");
        assert_eq!(&corpus.positives[0].text[corpus.positives[0].secret.clone()], b"abcd");
        assert_eq!(corpus.negatives.len(), 1);
        assert_eq!(corpus.negatives[0].0, PathBuf::from("b"));
        assert_eq!(corpus.negatives[0].1, b"plain");

        for bad in [
            "not json",
            "{\"id\":\"a\",\"kind\":\"log\",\"label\":\"other\",\"secret_kind\":null,\"secret_start\":null,\"secret_end\":null,\"text\":\"x\"}",
            "{\"id\":\"a\",\"kind\":\"other\",\"label\":\"not-secret\",\"secret_kind\":null,\"secret_start\":null,\"secret_end\":null,\"text\":\"x\"}",
            "{\"id\":\"a\",\"kind\":\"log\",\"label\":\"secret\",\"secret_kind\":\"x\",\"secret_start\":9,\"secret_end\":10,\"text\":\"x\"}",
            "{\"id\":\"a\",\"kind\":\"log\",\"label\":\"not-secret\",\"secret_kind\":\"x\",\"secret_start\":null,\"secret_end\":null,\"text\":\"x\"}",
        ] {
            assert!(parse_corpus(bad).is_err(), "{bad}");
        }
    }

    struct AlwaysSuppress(Arc<AtomicUsize>);

    impl Classifier for AlwaysSuppress {
        fn model_id(&self) -> &'static str {
            "fake-model"
        }

        fn model_version(&self) -> &'static str {
            "test"
        }

        fn classify(&self, _candidate: &[u8], _context: &Context<'_>) -> Result<Decision, ClassifyError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Decision { score: 0.0, confidence: 1.0, explanation: vec![FeatureContribution { feature: "fake", contribution: -1.0 }] })
        }
    }

    #[test]
    fn evaluates_before_and_after_a_classifier_on_the_same_corpus() {
        // Runtime-built entropy-shaped token, so the source holds no secret-shaped test literal.
        let mut rng = 0x1234_5678_9abc_def1u64;
        let token: String = (0..32)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                char::from(alphabet[usize::try_from(rng.checked_rem(alphabet.len() as u64).unwrap_or(0)).unwrap_or(0)])
            })
            .collect();
        let text = format!("deploy with {token} today");
        let start = text.find(&token).expect("token position");
        let num = serde_json::json!({
            "id": "token",
            "kind": "log",
            "label": "secret",
            "secret_kind": "high-entropy",
            "secret_start": start,
            "secret_end": start.saturating_add(token.len()),
            "text": text,
        });
        let line = serde_json::to_string(&num).expect("json");
        let corpus = parse_corpus(&line).expect("corpus");
        let policy = DecisionPolicy::DEFAULT;

        let before = evaluate_corpus(None, &corpus, policy).expect("before");
        assert_eq!(before.detectors["high-entropy"].detected, 1);
        let before_text = render_corpus(&before, None, policy, None);
        assert!(before_text.contains("classifier: none"));

        let calls = Arc::new(AtomicUsize::new(0));
        let classifier: Arc<dyn Classifier> = Arc::new(AlwaysSuppress(calls.clone()));
        let after = evaluate_corpus(Some(&classifier), &corpus, policy).expect("after");
        assert_eq!(after.detectors["high-entropy"].detected, 0);
        assert!(calls.load(Ordering::SeqCst) >= 1);
        let after_text = render_corpus(&after, Some(&classifier), policy, None);
        assert!(after_text.contains("model_id=fake-model"));
        assert!(after_text.contains("high-entropy detector false positives on negatives"));
        assert_eq!(classify_decision(Ok(Decision { score: 0.0, confidence: 1.0, explanation: vec![] }), &policy), Verdict::Suppress);
    }

    #[test]
    fn margin_threshold_maps_to_a_logistic_score_cutoff_without_a_confidence_floor() {
        let zero = decision_policy_for_margin(0.0).expect("zero margin");
        assert!((zero.keep_at_or_above - 0.5).abs() < f32::EPSILON);
        assert_eq!(zero.min_suppress_confidence, 0.0);

        let minus_one = decision_policy_for_margin(-1.0).expect("minus one margin");
        assert!((minus_one.keep_at_or_above - 0.268_941_43).abs() < 1e-6, "{}", minus_one.keep_at_or_above);
        assert_eq!(minus_one.min_suppress_confidence, 0.0);
        assert_eq!(minus_one.validate(), Ok(()));

        assert!(decision_policy_for_margin(f64::NAN).is_err());
        assert!(decision_policy_for_margin(f64::INFINITY).is_err());
        assert!(decision_policy_for_margin(f64::NEG_INFINITY).is_err());
    }
}

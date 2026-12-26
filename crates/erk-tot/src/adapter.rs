//! The real tot model adapter: load a pinned tot string model and answer erk's classifier
//! seam calls with it (see [`TotClassifier`]).
#![deny(clippy::arithmetic_side_effects)]

use std::io::Read as _;
use std::path::Path;

use erk_scan::{
    Classifier as ErkClassifier, ClassifyError, Context as ErkContext, Decision as ErkDecision,
    FeatureContribution as ErkFeatureContribution,
};
use tot_model::classify::{Classifier as TotClassifierImpl, Context as TotContext};
use tot_model::{Limits, ModelId};

use crate::config::ConfigError;

/// A loaded, pinned tot string model, linear or trees, that implements erk's [`Classifier`](erk_scan::Classifier) seam.
///
/// The model is loaded and checked once; [`Self::classify`] is pure, deterministic and does no
/// I/O. The adapter maps erk's bounded context fields to tot's context unchanged and narrows tot's
/// `f64` score, confidence and explanation contributions to `f32`, rejecting non-finite or
/// out-of-range values with static [`ClassifyError`] variants. Errors and explanations never
/// contain candidate or context bytes.
#[derive(Clone, Debug)]
pub struct TotClassifier {
    inner: TotClassifierImpl,
}

/// The canonical tot model id of `bytes` (`sha256:` and 64 lowercase hex digits).
///
/// This is the pin [`TotClassifier::load`] and `ERK_CLASSIFIER_PIN` expect. It is the SHA-256 of
/// tot's canonical model form under tot's domain tag, not the raw file hash.
pub fn model_id_of(bytes: &[u8]) -> Result<String, ConfigError> {
    let limits = Limits::default();
    tot_model::id_of(bytes, &limits).map(|id| id.as_str().to_owned()).map_err(|_| ConfigError::InvalidModel)
}

impl TotClassifier {
    /// Loads `path` and checks that its canonical tot model id equals `pin`.
    ///
    /// The file is read at most tot's `max_bytes` limit. A bad pin, unreadable path, invalid model
    /// or pin mismatch returns a static [`ConfigError`] without echoing model bytes or path.
    pub fn load(path: &Path, pin: &str) -> Result<Self, ConfigError> {
        let pin = ModelId::parse(pin).map_err(|_| ConfigError::InvalidPin)?;
        let limits = Limits::default();
        let cap = u64::try_from(limits.max_bytes).unwrap_or(u64::MAX).saturating_add(1);
        let file = std::fs::File::open(path).map_err(|_| ConfigError::UnreadableModel)?;
        let mut bytes = Vec::new();
        file.take(cap).read_to_end(&mut bytes).map_err(|_| ConfigError::UnreadableModel)?;
        if bytes.len() > limits.max_bytes {
            return Err(ConfigError::InvalidModel);
        }
        let actual = tot_model::id_of(&bytes, &limits).map_err(|_| ConfigError::InvalidModel)?;
        if actual != pin {
            return Err(ConfigError::PinMismatch);
        }
        let inner = TotClassifierImpl::load(&bytes, &pin, &limits).map_err(|_| ConfigError::InvalidModel)?;
        Ok(Self { inner })
    }

    /// Loads the model named by [`ENV_MODEL`](crate::ENV_MODEL) and pinned by
    /// [`ENV_PIN`](crate::ENV_PIN); `Ok(None)` when neither is set.
    pub fn from_env() -> Result<Option<Self>, ConfigError> {
        let Some((model, pin)) = crate::config::env_pair()? else {
            return Ok(None);
        };
        load_from_parts(Some(&model), Some(&pin))
    }

    /// The model's stable non-secret id (`sha256:...`).
    pub fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    /// The model's stable non-secret version string (its `meta.model_version` or tot's feature tag).
    pub fn model_version(&self) -> &str {
        self.inner.model_version()
    }

    /// Classifies one candidate with its bounded context, mapping tot's decision to erk's types.
    pub fn classify(&self, candidate: &[u8], context: &ErkContext<'_>) -> Result<ErkDecision, ClassifyError> {
        let tot_context = TotContext {
            before: context.before,
            after: context.after,
            kind: context.kind,
            truncated_before: context.truncated_before,
            truncated_after: context.truncated_after,
        };
        let decision = self.inner.classify(candidate, &tot_context).map_err(map_error)?;
        let score = unit_f32(decision.score).ok_or(ClassifyError::InvalidScore)?;
        let confidence = unit_f32(decision.confidence).ok_or(ClassifyError::InvalidConfidence)?;
        let mut explanation = Vec::with_capacity(decision.explanation.len());
        for term in decision.explanation {
            let contribution = finite_f32(term.contribution).ok_or(ClassifyError::NonFiniteContribution)?;
            explanation.push(ErkFeatureContribution { feature: term.feature, contribution });
        }
        Ok(ErkDecision { score, confidence, explanation })
    }
}

impl ErkClassifier for TotClassifier {
    fn model_id(&self) -> &str {
        self.model_id()
    }

    fn model_version(&self) -> &str {
        self.model_version()
    }

    fn classify(&self, candidate: &[u8], context: &ErkContext<'_>) -> Result<ErkDecision, ClassifyError> {
        self.classify(candidate, context)
    }
}

/// Validates a pair from already-read strings; used by [`TotClassifier::from_env`] and unit tests
/// that must not read the host environment.
pub(crate) fn load_from_parts(model: Option<&str>, pin: Option<&str>) -> Result<Option<TotClassifier>, ConfigError> {
    match crate::config::pair(model, pin)? {
        Some((model, pin)) => TotClassifier::load(Path::new(model), pin).map(Some),
        None => Ok(None),
    }
}

fn map_error(error: tot_model::classify::ClassifyError) -> ClassifyError {
    match error {
        tot_model::classify::ClassifyError::ModelUnavailable => ClassifyError::ModelUnavailable,
        tot_model::classify::ClassifyError::Failed { reason } => ClassifyError::Failed { reason },
        _ => ClassifyError::Failed { reason: "model error" },
    }
}

fn unit_f32(value: f64) -> Option<f32> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return None;
    }
    finite_f32(value).filter(|narrowed| (0.0..=1.0).contains(narrowed))
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "erk's decision type is f32 while tot's is f64; callers validate range and finiteness after narrowing"
)]
fn finite_f32(value: f64) -> Option<f32> {
    let narrowed = value as f32;
    narrowed.is_finite().then_some(narrowed)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use erk_testkit::Scratch;
    use tot_model::classify::Context as DirectContext;

    use super::*;

    /// A tiny valid linear model in tot's format, built at run time from tot's own feature names,
    /// so this source holds no secret-shaped model bytes.
    fn synthetic_model(bias: f64, weighted: &[(&str, f64)]) -> String {
        let mut names = String::new();
        let mut weights = String::new();
        for (index, name) in tot_model::features::NAMES.iter().enumerate() {
            if index > 0 {
                names.push(',');
                weights.push(',');
            }
            let _ = write!(names, "\"{name}\"");
            let value = weighted.iter().find(|(key, _)| key == name).map_or(0.0, |(_, value)| *value);
            let _ = write!(weights, "{value:?}");
        }
        format!(
            "{{\"format\":1,\"features\":{},\"input_precision\":\"f64\",\"feature_names\":[{}],\"margin_threshold\":0.0,\"meta\":{{\"features\":\"{}\"}},\"model\":{{\"linear\":{{\"bias\":{bias:?},\"weights\":[{}]}}}}}}",
            tot_model::features::NAMES.len(),
            names,
            tot_model::features::TAG,
            weights
        )
    }

    /// Two trees that split on tot's `prefix_quote` and `prefix_secret_word`, in tot's format.
    fn synthetic_trees() -> String {
        let feature = |name: &str| tot_model::features::NAMES.iter().position(|known| *known == name).expect("tot has the feature");
        let tree = |name: &str, below: f64, above: f64| {
            format!(
                "{{\"nodes\":[{{\"split\":{{\"feature\":{},\"threshold\":0.5,\"left\":1,\"right\":2,\"missing\":\"left\"}}}},{{\"leaf\":{below:?}}},{{\"leaf\":{above:?}}}]}}",
                feature(name)
            )
        };
        let names: Vec<String> = tot_model::features::NAMES.iter().map(|name| format!("\"{name}\"")).collect();
        format!(
            "{{\"format\":1,\"features\":{},\"input_precision\":\"f64\",\"feature_names\":[{}],\"margin_threshold\":0.0,\"meta\":{{\"features\":\"{}\"}},\"model\":{{\"trees\":{{\"base_score\":-0.5,\"trees\":[{},{}]}}}}}}",
            names.len(),
            names.join(","),
            tot_model::features::TAG,
            tree("prefix_quote", -1.0, 0.25),
            tree("prefix_secret_word", -2.0, 1.5)
        )
    }

    fn scratch_model(bytes: &str) -> (Scratch, std::path::PathBuf, String) {
        let dir = Scratch::new("erk-tot-model");
        let path = dir.path().join("model.json");
        std::fs::write(&path, bytes).expect("write model");
        let pin = model_id_of(bytes.as_bytes()).expect("model id");
        (dir, path, pin)
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn load_and_classify_match_tot_for_the_same_context() {
        assert_answers_as_tot(&synthetic_model(-2.0, &[("prefix_secret_word", 3.0), ("len_bytes", 0.1)]));
    }

    /// tot's shipped secret model is trees since tinkworks/tot#215.
    #[test]
    fn a_tree_model_loads_and_answers_as_tot_does() {
        let score = assert_answers_as_tot(&synthetic_trees());
        // -0.5 + 0.25 + 1.5: the candidate is quoted, after a secret word.
        assert!((score - 1.0 / (1.0 + (-1.25f32).exp())).abs() < 1e-6, "{score}");
    }

    /// Loads `bytes` through erk's adapter and through tot, and compares their answers for one
    /// candidate. Returns the score.
    fn assert_answers_as_tot(bytes: &str) -> f32 {
        let (_dir, path, pin) = scratch_model(bytes);
        let ours = TotClassifier::load(&path, &pin).expect("load");
        assert_eq!(ours.model_id(), pin);
        assert_eq!(ours.model_version(), tot_model::features::TAG);
        assert_eq!(ErkClassifier::model_id(&ours), pin);

        let model_id = ModelId::parse(&pin).expect("parse pin");
        let direct = TotClassifierImpl::load(bytes.as_bytes(), &model_id, &Limits::default()).expect("direct load");
        let input = b"password = \"hunter2-candidate\"";
        let candidate = b"hunter2-candidate";
        let start = input.windows(candidate.len()).position(|w| w == candidate).expect("candidate position");
        let range = start..start.saturating_add(candidate.len());
        let context = ErkContext::around(input, range, "high-entropy", erk_scan::CONTEXT_BYTES);
        let direct_context = DirectContext {
            before: context.before,
            after: context.after,
            kind: context.kind,
            truncated_before: context.truncated_before,
            truncated_after: context.truncated_after,
        };
        let decision = ours.classify(candidate, &context).expect("classify");
        let expected = direct.classify(candidate, &direct_context).expect("direct classify");
        assert_eq!(decision.validate(), Ok(()));
        assert!((f64::from(decision.score) - expected.score).abs() < 1e-6);
        assert!((f64::from(decision.confidence) - expected.confidence).abs() < 1e-6);
        assert_eq!(decision.explanation.len(), expected.explanation.len());
        for (got, want) in decision.explanation.iter().zip(&expected.explanation) {
            assert_eq!(got.feature, want.feature);
            assert!((f64::from(got.contribution) - want.contribution).abs() < 1e-6);
        }
        assert_eq!(decision, ours.classify(candidate, &context).expect("deterministic"));
        assert_send_sync::<TotClassifier>();
        decision.score
    }

    #[test]
    fn load_rejects_bad_pins_missing_invalid_and_mismatched_models_without_echoing_bytes() {
        let bytes = synthetic_model(-1.0, &[]);
        let (_dir, path, pin) = scratch_model(&bytes);
        assert_eq!(TotClassifier::load(&path, "not-a-pin").err(), Some(ConfigError::InvalidPin));

        let absent = path.with_file_name("absent.json");
        assert_eq!(TotClassifier::load(&absent, &pin).err(), Some(ConfigError::UnreadableModel));

        let other_pin = format!("sha256:{}", "0".repeat(64));
        assert_eq!(TotClassifier::load(&path, &other_pin).err(), Some(ConfigError::PinMismatch));

        let marker = "model bytes that must not be echoed";
        let bad_path = path.with_file_name("bad.json");
        std::fs::write(&bad_path, marker).expect("write invalid model");
        let err = TotClassifier::load(&bad_path, &pin).expect_err("invalid model");
        assert_eq!(err, ConfigError::InvalidModel);
        assert!(!err.to_string().contains(marker));
        assert!(!err.to_string().contains("must not"));

        let wrong_features = "{\"format\":1,\"features\":1,\"input_precision\":\"f64\",\"margin_threshold\":0.0,\"model\":{\"linear\":{\"bias\":0.0,\"weights\":[0.0]}}}";
        let wrong_pin = model_id_of(wrong_features.as_bytes()).expect("id of structurally valid model");
        let wrong_path = path.with_file_name("wrong-features.json");
        std::fs::write(&wrong_path, wrong_features).expect("write wrong-feature model");
        assert_eq!(TotClassifier::load(&wrong_path, &wrong_pin).err(), Some(ConfigError::InvalidModel));
    }

    #[test]
    fn load_from_parts_handles_absent_incomplete_empty_and_valid_pairs() {
        let bytes = synthetic_model(-2.0, &[]);
        let (dir, path, pin) = scratch_model(&bytes);
        let model = path.to_str().expect("utf-8 model path");
        assert!(load_from_parts(None, None).expect("absent").is_none());
        assert_eq!(load_from_parts(Some(model), None).err(), Some(ConfigError::IncompleteEnvironment));
        assert_eq!(load_from_parts(None, Some(&pin)).err(), Some(ConfigError::IncompleteEnvironment));
        assert_eq!(load_from_parts(Some(""), Some(&pin)).err(), Some(ConfigError::EmptyModelPath));
        assert_eq!(load_from_parts(Some(model), Some("")).err(), Some(ConfigError::EmptyPin));
        let loaded = load_from_parts(Some(model), Some(&pin)).expect("valid pair").expect("loaded");
        assert_eq!(loaded.model_id(), pin);
        drop(dir);
    }

    #[test]
    fn invalid_scores_confidences_and_contributions_are_rejected() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            assert_eq!(unit_f32(bad), None, "{bad:?}");
        }
        assert_eq!(unit_f32(0.0), Some(0.0));
        assert_eq!(unit_f32(1.0), Some(1.0));
        assert_eq!(finite_f32(1e300), None);
        assert_eq!(finite_f32(-0.5), Some(-0.5));
        assert_eq!(finite_f32(f64::NAN), None);
    }
}

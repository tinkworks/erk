//! Optional adapter that attaches [tot](https://github.com/tinkworks/tot)'s secret classifier
//! behind `erk-scan`'s classifier seam.
//!
//! The adapter is compiled only with the `model` feature (`model = ["dep:tot-model"]`); default
//! builds compile no `tot-model` dependency and no model ships in erk. With the feature enabled,
//! `TotClassifier` loads and pins a tot string model (linear or trees) once and implements
//! `erk_scan::Classifier` by forwarding to `tot_model::classify`, mapping scores, confidence and
//! static feature contributions and returning static errors that never quote model, candidate or
//! context bytes.
//!
//! Configuration is explicit and fail-closed:
//!
//! - `ERK_CLASSIFIER_MODEL` is the path to a tot model file.
//! - `ERK_CLASSIFIER_PIN` is its tot model id: `sha256:` followed by 64 lowercase hex digits, as
//!   produced by `tot_model::id_of` (the id of tot's canonical model form, not the raw file hash).
//! - Neither variable is set: no classifier, unchanged scanning.
//! - Only one is set, or either is empty, malformed, unreadable or mismatched: a static
//!   [`ConfigError`]. With the `model` feature disabled, any variable set returns
//!   [`ConfigError::FeatureDisabled`].
//!
//! `erk` is a best effort, not a guarantee: a classifier can only suppress entropy candidates.

mod config;
pub use config::{ConfigError, ENV_MODEL, ENV_PIN};

#[cfg(feature = "model")]
mod adapter;
#[cfg(feature = "model")]
pub use adapter::{TotClassifier, model_id_of};

use erk_scan::Classifier;

/// Loads the configured classifier from [`ENV_MODEL`] and [`ENV_PIN`], returning `Ok(None)` when
/// neither is set.
///
/// With the `model` feature enabled this is a `TotClassifier` behind a boxed
/// [`Classifier`]. Without it, any configured variable is a safe
/// [`ConfigError::FeatureDisabled`] error. Errors never contain model bytes, candidate bytes or
/// environment values.
pub fn load_from_env() -> Result<Option<Box<dyn Classifier>>, ConfigError> {
    #[cfg(feature = "model")]
    {
        Ok(TotClassifier::from_env()?.map(|classifier| Box::new(classifier) as Box<dyn Classifier>))
    }
    #[cfg(not(feature = "model"))]
    {
        match config::env_pair()? {
            None => Ok(None),
            Some(_) => Err(ConfigError::FeatureDisabled),
        }
    }
}

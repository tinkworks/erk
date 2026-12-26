//! Configuration env names and the static error type of the optional tot classifier adapter.

use std::fmt;

/// Environment variable naming the path to the tot model file to load.
pub const ENV_MODEL: &str = "ERK_CLASSIFIER_MODEL";
/// Environment variable naming the pinned tot model id (`sha256:` and 64 lowercase hex digits).
pub const ENV_PIN: &str = "ERK_CLASSIFIER_PIN";

/// Why a classifier could not be configured or loaded.
///
/// Every variant is static: a message never contains model file bytes, candidate text or context
/// bytes. The path and pin values come from the environment and are never echoed either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// A classifier was requested, but this build has no `model` feature enabled.
    FeatureDisabled,
    /// Exactly one of [`ENV_MODEL`] and [`ENV_PIN`] was set; both or neither are required.
    IncompleteEnvironment,
    /// One of the environment variables is not valid UTF-8.
    InvalidEnvironment,
    /// [`ENV_MODEL`] is set to an empty path.
    EmptyModelPath,
    /// [`ENV_PIN`] is set to an empty string.
    EmptyPin,
    /// [`ENV_PIN`] is not `sha256:` followed by 64 lowercase hex digits.
    InvalidPin,
    /// The model file could not be opened or read.
    UnreadableModel,
    /// The model file is not a valid tot model, linear or trees, for tot's string features.
    InvalidModel,
    /// The model file's canonical id does not match [`ENV_PIN`].
    PinMismatch,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::FeatureDisabled => {
                "classifier model requested by ERK_CLASSIFIER_MODEL/ERK_CLASSIFIER_PIN, but this build has no classifier model feature"
            }
            Self::IncompleteEnvironment => "the classifier needs both ERK_CLASSIFIER_MODEL and ERK_CLASSIFIER_PIN (both or neither)",
            Self::InvalidEnvironment => "ERK_CLASSIFIER_MODEL/ERK_CLASSIFIER_PIN is not valid UTF-8",
            Self::EmptyModelPath => "ERK_CLASSIFIER_MODEL is empty",
            Self::EmptyPin => "ERK_CLASSIFIER_PIN is empty",
            Self::InvalidPin => "ERK_CLASSIFIER_PIN must be sha256: followed by 64 lowercase hex digits",
            Self::UnreadableModel => "the classifier model file cannot be read",
            Self::InvalidModel => "the classifier model is not a valid tot string model",
            Self::PinMismatch => "the classifier model file does not match ERK_CLASSIFIER_PIN",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ConfigError {}

/// Validates a model/pin pair from any source, without reading the environment or the filesystem.
///
/// Absent both is no classifier; one alone is incomplete; empty values are rejected.
pub(crate) fn pair<'a>(model: Option<&'a str>, pin: Option<&'a str>) -> Result<Option<(&'a str, &'a str)>, ConfigError> {
    match (model, pin) {
        (None, None) => Ok(None),
        (Some(model), Some(pin)) => {
            if model.is_empty() {
                return Err(ConfigError::EmptyModelPath);
            }
            if pin.is_empty() {
                return Err(ConfigError::EmptyPin);
            }
            Ok(Some((model, pin)))
        }
        _ => Err(ConfigError::IncompleteEnvironment),
    }
}

fn env_string(name: &str) -> Result<Option<String>, ConfigError> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(value) => value.into_string().map(Some).map_err(|_| ConfigError::InvalidEnvironment),
    }
}

/// Reads and validates [`ENV_MODEL`] and [`ENV_PIN`] from the process environment.
///
/// Returns `Ok(None)` only when both are unset. Missing or unreadable values are configuration
/// errors; no value is included in an error message.
pub(crate) fn env_pair() -> Result<Option<(String, String)>, ConfigError> {
    let model = env_string(ENV_MODEL)?;
    let pin = env_string(ENV_PIN)?;
    match (model.as_deref(), pin.as_deref()) {
        (None, None) => Ok(None),
        (Some(model), Some(pin)) => match pair(Some(model), Some(pin))? {
            Some((model, pin)) => Ok(Some((model.to_owned(), pin.to_owned()))),
            None => Ok(None),
        },
        _ => Err(ConfigError::IncompleteEnvironment),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_are_absent_incomplete_empty_or_valid() {
        assert_eq!(pair(None, None), Ok(None));
        assert_eq!(pair(Some("model.json"), None), Err(ConfigError::IncompleteEnvironment));
        assert_eq!(pair(None, Some("sha256:abc")), Err(ConfigError::IncompleteEnvironment));
        assert_eq!(pair(Some(""), Some("sha256:abc")), Err(ConfigError::EmptyModelPath));
        assert_eq!(pair(Some("model.json"), Some("")), Err(ConfigError::EmptyPin));
        assert_eq!(pair(Some("model.json"), Some("sha256:abc")), Ok(Some(("model.json", "sha256:abc"))));
    }

    #[test]
    fn every_config_error_has_a_static_display_and_is_std_error() {
        let errors = [
            ConfigError::FeatureDisabled,
            ConfigError::IncompleteEnvironment,
            ConfigError::InvalidEnvironment,
            ConfigError::EmptyModelPath,
            ConfigError::EmptyPin,
            ConfigError::InvalidPin,
            ConfigError::UnreadableModel,
            ConfigError::InvalidModel,
            ConfigError::PinMismatch,
        ];
        for error in errors {
            assert!(!error.to_string().is_empty(), "{error:?}");
            let _: &dyn std::error::Error = &error;
        }
        assert!(ConfigError::IncompleteEnvironment.to_string().contains(ENV_MODEL));
        assert!(ConfigError::InvalidPin.to_string().contains("sha256:"));
    }
}

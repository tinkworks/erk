- Adds public `Scanner::with_classifier` and `builtin_with_classifier` wiring for the tot classifier
  seam, attached to `high-entropy` candidates only, and an optional `tot-classifier` build feature
  that loads a pinned tot model from `ERK_CLASSIFIER_MODEL`/`ERK_CLASSIFIER_PIN` for `scan`,
  `redact` and `hook`. No model ships and scanning without one is unchanged.

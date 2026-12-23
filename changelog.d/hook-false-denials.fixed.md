- Fewer false hits, so `erk hook` no longer denies these writes: the workflow permission `id-token: write`, the
  type of a secret-named field or parameter in a one-line Rust declaration (`token: TokenIndex`,
  `token: Option<Secret>`), and `GH_TOKEN="$(gh auth token)"`. A literal token in the same places is still found.

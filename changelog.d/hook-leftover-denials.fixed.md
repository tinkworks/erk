- Fewer false hits, so `erk hook` no longer denies these writes: the type of a secret-named field in a Rust
  `struct` written over several lines, `token: Uuid` and `token: auth::Token` in a Rust declaration,
  `GH_TOKEN=$(gh auth token) cmd` and `--token=$(gh auth token)`. A literal token in the same places is still found.
- Whatever the shell joins to a quoted value of an environment-style key is now a hit with it:
  `GH_TOKEN="${X}"hunter2x`, and also `TOKEN="$A""$B"`.

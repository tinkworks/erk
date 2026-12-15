- `erk known add` enrolls your own secrets from environment variables (`--from-env`) or dotenv-style
  files (`--from-file`) as keyed hashes only; `list` and `remove` manage the labels. Nothing prints
  or stores a secret in clear, the key lives in a separate private file, and erk is a best effort,
  not a guarantee.

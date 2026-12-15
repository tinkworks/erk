- `erk scan` and `erk redact` now match your enrolled known secrets: a hit uses kind `known` and
  placeholder `[ERK:known:<digest>]`, and `erk scan` reports the entry's label (plain `label
  <label>`, or a `label` field in `--json`), never the secret. Both commands take `--state-dir`
  and fail closed if the store's key is missing or the store is malformed.

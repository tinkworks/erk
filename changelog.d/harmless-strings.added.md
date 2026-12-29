- `erk harmless add FILE --at LINE:COLUMN` marks a `high-entropy` string as harmless, so `scan`, `redact`
  and `hook` don't flag it again; `list` and `remove` manage the marks. Only keyed hashes are kept, in
  `harmless.json`. Provider keys, values of secret-like names and known secrets can't be marked.
- `erk-scan`: `Harmless` and `builtin_with_harmless`; `erk-store`: `Store::harmless`.

- `erk scan --transcript` and `erk redact --transcript` read Claude Code transcript JSON Lines,
  scan every string value and object key, keep the JSON structure (clean lines byte-for-byte),
  report each hit's line and field path without ever printing the secret, and share the
  `--state-dir` known-secret store; erk is a best effort, not a guarantee.

- `erk hook` reads the JSON that Claude Code hooks pass on stdin, keeps it valid, and answers a
  finding with a block decision (or with `--redact`, redacted `updatedInput` / `updatedToolOutput`
  where Claude Code supports rewriting) without ever printing the secret; it shares the
  `--state-dir` known-secret store with `scan` and `redact` and is a best effort, not a guarantee.

- `erk redact` with `--log`, `--diff` or a list of lines changed its own output when run twice on
  certificates, public keys or wrapped images that share a line, if one of them had a secret on one of
  its lines: the second run also redacted the next block. Both are now redacted at once.

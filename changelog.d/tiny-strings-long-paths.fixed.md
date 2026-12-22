- Transcripts and hook payloads with very many tiny strings take a small part of the time they took:
  a detector is not run on a text shorter than anything it can find. What is found is the same.
- Many findings below one very long field path, or in a diff file with one, take less time and memory. A
  path over 8192 bytes is now reported as `[erk:unscanned]`, never cut, and the JSON report adds
  `"truncated":true`; the findings at it are reported and redacted as before.
- A transcript line with more findings than the scan limit is refused at the limit, not after the whole line.

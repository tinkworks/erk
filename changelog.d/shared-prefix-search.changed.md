- Scanning is much faster on ordinary text (25 times on 16 MiB of prose, docs/benchmarks.md B3): the
  detectors share one search for the prefixes, key names and header names they start from. The findings
  are the same as before.
- `STREAM_CARRY_BYTES` is 768 KiB, up from 512 KiB: a stream now holds up to that much of its input, and
  reads each byte fewer times.

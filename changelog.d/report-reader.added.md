- `erk_scan::ReportDoc` reads and writes the versioned report JSON (all three finding shapes),
  ignoring unknown fields, refusing another version, refusing a finding that mixes position
  shapes and bounding the size of what it reads; documented in `docs/report.md` with examples.
- Reports are bounded where erk writes them: a string over its limit is cut and ends with
  `[erk:cut]`, and findings past 100,000 or 16 MiB are left out; either adds `"truncated":true`,
  a new optional report field (version stays 1).

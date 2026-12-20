- `erk_scan::ReportDoc` reads and writes the versioned report JSON (all three finding shapes),
  ignoring unknown fields, refusing another version and bounding the size of what it reads;
  documented in `docs/report.md` with examples.

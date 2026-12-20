# Report format

One JSON report that waaagh, mek and reseetz read: what was found, which rule and where, and
never the secret. erk is a best effort, not a guarantee: a secret no rule knows is not in the
report because it was not found.

- Schema: [report.schema.json](report.schema.json) (what erk writes). Examples that the tests read
  and write back: [crates/erk-scan/report-examples/](../crates/erk-scan/report-examples/). Version rules: [versioning.md](versioning.md).
- Writer: `Report::to_json` and `erk scan|redact --json`. Reader: `erk_scan::ReportDoc::parse`, which
  also writes (`to_json`) all three position shapes (byte span, transcript field, diff or log cell).
- No secret in a report: no value, no prefix, no plain hash. A placeholder holds the kind and a
  32-bit keyed digest (see the crate README), which reveals nothing of the secret. A `label` is
  chosen by the user who enrolled a known secret, not read from the input.
- **Version.** `version` is an integer, `1` today. The reader refuses any other (`UnsupportedVersion`),
  and ignores fields it does not know, so an additive field of a later writer within version 1 does
  not break an older reader. The schema describes what this erk writes and so lists no extras.
- **Limits.** The reader takes a stranger's text, so it bounds it: 16 MiB of text
  (`MAX_REPORT_BYTES`), 100,000 findings (`MAX_FINDINGS`), 4096 bytes for `source`, `path` and
  `field` (`MAX_TEXT_BYTES`), 64 for a `label` and a kind. It also checks that `count` is the
  number of findings, that a placeholder is `[ERK:<kind>:<8 hex>]` of the finding's own kind and
  that a position has exactly one of the three shapes. An error names a line and column or a
  limit, never a byte of the text.
- Tests: `report_doc.rs` has property tests (tear): reading back what was written gives the same
  report for any strings, no byte sequence panics the reader, and no report holds a four-byte
  window of a planted secret. The e2e test reads every CLI `--json` output with `ReportDoc`.

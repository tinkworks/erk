# Report format

One JSON report that waaagh, mek and reseetz read: what was found, which rule and where, and
never the secret. erk is a best effort, not a guarantee: a secret no rule knows is not in the
report because it was not found.

- Schema: [report.schema.json](report.schema.json) (what erk writes). Examples that the tests read
  and write back: [crates/erk-scan/report-examples/](../crates/erk-scan/report-examples/). Version rules: [versioning.md](versioning.md).
- Writer: `Report::to_json` and `erk scan|redact --json`. Reader: `erk_scan::ReportDoc::parse`, which
  also writes (`to_json`) all three position shapes (byte span, transcript field, diff or log cell).
- No secret in a report: no value, no prefix, no plain hash. The names in it (`source`, a diff's
  `path`, a transcript's `field`) come from the input, so the writer scans each with a scanner and
  redacts it before it cuts it (a token across the cut is already a placeholder); `ReportDoc::to_json`
  uses the built-in detectors and `to_json_with` the scanner you pass (the CLI passes its own, with
  known secrets). A name no detector knows is written as it is, and a name too large to scan is
  `[erk:unscanned]` (`UNSCANNED`). So is a diff's `path` or a transcript's `field` over 8192 bytes in
  every report of the CLI, `--json` or not: it is never cut before it is scanned, and the finding at it
  is reported and redacted like any other. A placeholder holds the kind and a
  32-bit keyed digest (see the crate README), which reveals nothing of the secret. A `label` is
  chosen by the user who enrolled a known secret, not read from the input.
- **Version.** `version` is an integer, `1` today. The reader refuses any other (`UnsupportedVersion`;
  only for text that is well-formed JSON, anything else is `Malformed`) and ignores fields it does
  not know, so an additive field of a later writer within version 1 does not break this reader. The
  schema describes what this erk writes and so lists no extras.
- **What keeps version 1.** Adding an optional field, such as `truncated`, a new `kind` name or a
  new optional finding field. Removing, renaming or retyping a field, making one required or
  changing a position shape bumps `version`. Not every reader is tolerant: reseetz treats an
  unknown key as an error, so it refuses a report with `truncated` (written only when set) or any
  later additive field until it learns it; a consumer that is strict must read this page for each
  erk release, and a tolerant one must still check `truncated`.
- **Limits.** One set, for the reader and the writer, so the reader takes whatever erk writes:
  16 MiB of text (`MAX_REPORT_BYTES`), 100,000 findings (`MAX_FINDINGS`), 4096 bytes for `source`,
  `path` and `field` (`MAX_TEXT_BYTES`), 64 for a `label` and a kind. The reader accepts `"truncated":false` too. It also checks that
  `count` is the number of findings, that a placeholder is `[ERK:<kind>:<8 hex>]` of the finding's
  own kind and that a position has exactly one of three shapes: a byte span (`start`, `end`), a
  transcript field (`line`, `field`) or a cell (`path` a string for a diff or `null` for a log,
  `line`, `column`). A key of another shape, a missing `path`, a `null` where the schema has none,
  a repeated key and an object written as an array are refused. The version is read first: any
  other is `UnsupportedVersion`. An error names a line and column or
  a limit, never a byte of the text; `ReadError` is `#[non_exhaustive]`.
  A span is read as written: a consumer checks `start` and `end` against its own input (in range, on
  a character boundary if it slices text) before it slices, because a report is not trusted.
- **Truncation.** The writer (`ReportDoc::to_json`, so `Report::to_json` and every `--json`) cuts a
  string over its limit on a character boundary and ends it with `[erk:cut]` (`CUT_MARK`), and
  leaves out the findings that would pass the size or count limit, and a finding the reader would
  refuse (`start >= end`, line or column 0, a kind or placeholder of the wrong form). Any of these, and
  a name that is `[erk:unscanned]`, adds `"truncated":true`
  after `count`, which is then the number written. A consumer must check `truncated`: a report
  without it is complete, one with it is not, and the redacted output is complete either way. A
  string that ends with `[erk:cut]`, or is `[erk:unscanned]`, is not a real path or field name.
- **Redacted names.** A `source`, `path` or `field` with `[ERK:` in it is not a real name either: part
  of it was redacted, so do not open it or look it up. This does not set `truncated`, because
  nothing was left out. It can happen to a harmless name that looks random, such as a script that a
  bundler names after its hash: its path can be written as `[ERK:high-entropy:<digest>].js`. The
  finding's `line` and `column` are still right.
- **Printing.** Strings come from the scanned input and can hold control characters (escape
  sequences, newlines, bidirectional marks): escape them before showing one in a terminal or a log.
- Tests: `report_doc.rs` has property tests (tear): reading back what was written gives the same
  report for any strings, whatever the writer writes the reader reads (long strings included), no
  byte sequence panics the reader, and no report holds a four-byte window of a planted secret. The
  e2e test reads every CLI `--json` output with `ReportDoc`, including one with an over-long field.
